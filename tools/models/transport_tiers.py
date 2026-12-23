#!/usr/bin/env python3
"""CIRISEdge shaped tier, edge 47.7.0: a deterministic model.

Run with ``python3 -I tools/models/transport_tiers.py``. Standard library only;
no network, no cargo, no files written, no random draws: every figure is
closed-form, so two runs print the same bytes.

The document that reads these tables is ``FSD/TRANSPORT_TIERS_MODEL.md``
(revision for edge 47.7.0, 2026-12-23; T5, the contact reserve, is new). Every constant below is copied from
the code, with the source constant named beside it. To re-pin a constant,
change it here, run the script, and paste the output into the document.

What the 47 shaper is (src/mesh/shape/shaper.rs): a shaped link carries only
fixed-size cells, in both directions, at times that are the previous time plus
a fresh exponential gap of mean 1/lambda, lambda = class bytes per second over
the cell size. At each time the cell is real if the window's real-cell budget
ceil(rho * lambda * W) has room and a message waits, otherwise cover. Real and
cover cells are the same length.

The previous revision (2026-11-04, git 3e0de457) modelled a 16,272-byte frame,
a divided node cap and canonical homing; that design is retired and its
sections are not computed here (the document says what replaced each).
"""
from __future__ import annotations

import math

# --------------------------------------------------------------------------
# Constants copied from the code (edge 47.0.1)
# --------------------------------------------------------------------------
SHAPED_CELL_BYTES = 1_400        # src/mesh/shape/mod.rs SHAPED_CELL_BYTES (before the seal, header included)
MIN_CELL_BYTES = 96              # src/mesh/shape/mod.rs MIN_CELL_BYTES
SEAL_OVERHEAD = 26               # src/mesh/shape/mod.rs SEAL_OVERHEAD
CELL_HEADER_LEN = 4              # src/mesh/shape/mod.rs CELL_HEADER_LEN
SEG_HEADER = 4                   # src/mesh/shape/cell.rs segment_overhead(false): lane, flags, len u16
SEG_HEADER_FIRST = 8             # src/mesh/shape/cell.rs segment_overhead(true): + total u32
MAX_SHAPED_MESSAGE = 64 * 1024 + 64   # src/mesh/shape/mod.rs MAX_SHAPED_MESSAGE
SHAPED_FRAME_LIMIT = 65_600      # src/store_port/plane.rs SHAPED_FRAME_LIMIT
MAX_SHAPED_FILE_BYTES = 16 * 1024     # src/mesh/shape/mod.rs MAX_SHAPED_FILE_BYTES
LARGE_ROW_BYTES = 64 * 1024      # CC 5.4.3 large_row_bytes (the kernel's rule, via src/store_port/plane.rs row_plane)
WIRE_OVERHEAD_PER_CELL = 26 + 107 + 83   # src/mesh/shape/mod.rs WIRE_OVERHEAD_PER_CELL
MONTH_SECONDS = 30 * 86_400      # src/mesh/shape/mod.rs MONTH_SECONDS
DEFAULT_RHO_MILLI = 500          # src/mesh/shape/mod.rs DEFAULT_RHO_MILLI
DEFAULT_WINDOW_S = 600           # src/mesh/shape/mod.rs DEFAULT_WINDOW_S
CELLULAR_WINDOW_S = 3_600        # src/mesh/shape/mod.rs CELLULAR_WINDOW_S
CONTACT_RUN_MAX = 3              # src/mesh/shape/mod.rs CONTACT_RUN_MAX
CONTACT_RESERVE_CELLS = 256      # src/mesh/shape/mod.rs CONTACT_RESERVE_CELLS
CONTACT_RESERVE_SHARE = 5        # src/mesh/shape/mod.rs CONTACT_RESERVE_SHARE: at most one cell in this many of the budget
SIGNED_ROW_BYTES = 4_900         # a hybrid-signed key-plane row, mean, measured 2026-12-23
DEFAULT_MAX_LINKS = 8            # src/mesh/shape/book.rs DEFAULT_MAX_LINKS (seat links inside, from 47.5.4)
SEAT_SHARE_MAX = 4               # src/mesh/shape/book.rs SEAT_SHARE_MAX: a seat's seat links, at most
NON_SEAT_FLOOR = DEFAULT_MAX_LINKS - SEAT_SHARE_MAX   # the non-seat share never falls below this

# (name, bytes/s, window s): src/mesh/shape/mod.rs RATE_* and BudgetClass::default_window_s
CLASSES = [
    ("seat", 33_000, DEFAULT_WINDOW_S),             # RATE_SEAT
    ("server", 7_000, DEFAULT_WINDOW_S),            # RATE_SERVER
    ("home", 2_800, DEFAULT_WINDOW_S),              # RATE_HOME
    ("phone-wifi", 1_400, DEFAULT_WINDOW_S),        # RATE_PHONE_WIFI
    ("phone-cellular", 350, CELLULAR_WINDOW_S),     # RATE_PHONE_CELLULAR
]

FILE_ROW_CELLS = 15   # CC 5.4.3 (rc23-pre10): a 16,384-byte file carried inside its row fills 15 shaped cells
P95 = 0.95
GB = 1e9

# --------------------------------------------------------------------------
# The code's arithmetic, re-stated
# --------------------------------------------------------------------------
CELL_CAPACITY = SHAPED_CELL_BYTES - CELL_HEADER_LEN      # cell.rs cell_capacity: 1,396
BODY_ONE = CELL_CAPACITY - SEG_HEADER                    # shaper.rs body_capacity: 1,392
FIRST_PIECE = CELL_CAPACITY - SEG_HEADER_FIRST           # 1,388
LATER_PIECE = CELL_CAPACITY - SEG_HEADER                 # 1,392


def cells_for(length: int) -> int:
    """shaper.rs Agreement::cells_for at the 1,400-byte cell."""
    if length <= BODY_ONE:
        return 1
    return 1 + math.ceil((length - FIRST_PIECE) / LATER_PIECE)


def max_len_in(cells: int) -> int:
    """Longest message that fits in `cells` cells."""
    if cells == 1:
        return BODY_ONE
    return FIRST_PIECE + (cells - 1) * LATER_PIECE


def lam(rate: int) -> float:
    """shaper.rs Agreement::lambda: cells per second."""
    return rate / SHAPED_CELL_BYTES


def reach_cells(rate: int, window_s: int) -> int:
    """shaper.rs Agreement::reach_cells: ceil(rho * lambda * W), at least 1."""
    num = DEFAULT_RHO_MILLI * rate * window_s * 1000
    den = 1000 * SHAPED_CELL_BYTES * 1000
    return max(1, -(-num // den))


def mean_gap_ms_code(rate: int) -> int:
    """shaper.rs Agreement::mean_gap_ms (integer, as the code reports it)."""
    return max(1, SHAPED_CELL_BYTES * 1000 // rate)


def gamma_cdf(k: int, x: float) -> float:
    """P(Gamma(k, 1) <= x): the sum of k unit exponential gaps."""
    if x <= 0:
        return 0.0
    s, term = 0.0, 1.0
    for i in range(k):
        if i:
            term *= x / i
        s += term
    return 1.0 - math.exp(-x) * s


def gamma_quantile(k: int, p: float) -> float:
    """Quantile of the sum of k unit exponential gaps; equals chi-square(2k, p) / 2."""
    lo, hi = 0.0, 1.0
    while gamma_cdf(k, hi) < p:
        hi *= 2
    for _ in range(100):
        mid = (lo + hi) / 2
        if gamma_cdf(k, mid) < p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def fmt_s(x: float) -> str:
    if x < 10:
        return f"{x:.2f}s"
    if x < 100:
        return f"{x:.1f}s"
    return f"{x / 60:.1f}m"


def table(headers: list[str], rows: list[list]) -> None:
    widths = [max(len(str(h)), *(len(str(r[i])) for r in rows)) for i, h in enumerate(headers)]
    print("  ".join(str(h).rjust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(str(c).rjust(w) for c, w in zip(r, widths)))


def h2(t: str) -> None:
    print("\n-- " + t)


# --------------------------------------------------------------------------
# Self-checks against the code's own tests and doc comments
# --------------------------------------------------------------------------
def self_check() -> None:
    # shaper.rs reach_and_queue_bounds_match_the_design_for_each_class
    want = {"server": 1_500, "home": 600, "phone-wifi": 300, "phone-cellular": 450, "seat": 7_072}
    for name, rate, w in CLASSES:
        assert reach_cells(rate, w) == want[name], name
    assert mean_gap_ms_code(7_000) == 200 and mean_gap_ms_code(33_000) == 42
    assert cells_for(1) == 1 and cells_for(1_392) == 1 and cells_for(1_393) == 2
    # mod.rs monthly_cover_bytes_each_way doc comment: phone-cellular x 8 links
    cell = SHAPED_CELL_BYTES
    assert 350 * MONTH_SECONDS * 8 * (cell + WIRE_OVERHEAD_PER_CELL) // cell == 8_377_344_000
    assert MAX_SHAPED_MESSAGE == SHAPED_FRAME_LIMIT
    assert cells_for(max_len_in(FILE_ROW_CELLS)) == FILE_ROW_CELLS
    assert cells_for(max_len_in(FILE_ROW_CELLS - 1) + 1) == FILE_ROW_CELLS
    # book.rs: three seats give each seat two seat links and six others
    assert seat_share(3) == 2 and seat_share(1) == 0 and seat_share(9) == SEAT_SHARE_MAX
    assert DEFAULT_MAX_LINKS - seat_share(100) == NON_SEAT_FLOOR


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------
def section_constants() -> None:
    h2("T0 the cell and the bounds (from the code)")
    frame_cells = cells_for(SHAPED_FRAME_LIMIT)
    rows = [
        ["cell before the seal", f"{SHAPED_CELL_BYTES:,} B", "mod.rs SHAPED_CELL_BYTES"],
        ["cell on the wire (sealed)", f"{SHAPED_CELL_BYTES + SEAL_OVERHEAD:,} B", "+ SEAL_OVERHEAD"],
        ["segment space per cell", f"{CELL_CAPACITY:,} B", "cell.rs cell_capacity (cell - CELL_HEADER_LEN)"],
        ["message bytes, one-cell message", f"{BODY_ONE:,} B", "shaper.rs body_capacity"],
        ["message bytes, first / later cell", f"{FIRST_PIECE:,} / {LATER_PIECE:,} B", "segment header 8 / 4"],
        ["wire bytes per cell, all framing", f"{SHAPED_CELL_BYTES + WIRE_OVERHEAD_PER_CELL:,} B", "+ WIRE_OVERHEAD_PER_CELL 216"],
        ["shaped frame (row) limit", f"{SHAPED_FRAME_LIMIT:,} B = {frame_cells} cells", "plane.rs SHAPED_FRAME_LIMIT = MAX_SHAPED_MESSAGE"],
        ["shaped_file_max_bytes", f"{MAX_SHAPED_FILE_BYTES:,} B (whole size)", "mod.rs MAX_SHAPED_FILE_BYTES; CC 5.4.3"],
        ["large_row_bytes", f"{LARGE_ROW_BYTES:,} B (encoded row)", "CC 5.4.3; kernel plane rule"],
        ["a 16 KiB file in its row", f"{FILE_ROW_CELLS} cells = frame of {max_len_in(FILE_ROW_CELLS - 1) + 1:,}..{max_len_in(FILE_ROW_CELLS):,} B", "CC 5.4.3; range from cells_for"],
        ["16,384 B alone (no row, no frame header)", f"{cells_for(MAX_SHAPED_FILE_BYTES)} cells", "lower bound, cells_for"],
        ["rho / window / cellular window", f"{DEFAULT_RHO_MILLI / 1000} / {DEFAULT_WINDOW_S} s / {CELLULAR_WINDOW_S} s", "DEFAULT_RHO_MILLI, DEFAULT_WINDOW_S, CELLULAR_WINDOW_S"],
        ["shaped links per node", f"{DEFAULT_MAX_LINKS} in all, seat links inside", "book.rs DEFAULT_MAX_LINKS"],
        ["a seat's seat-link share", f"other seats in force, at most {SEAT_SHARE_MAX}", "book.rs seat_share, SEAT_SHARE_MAX"],
        ["contact cells in a row while sync waits", f"at most {CONTACT_RUN_MAX} in 4", "mod.rs CONTACT_RUN_MAX"],
    ]
    table(["quantity", "value", "source"], rows)


def section_schedule() -> None:
    h2("T1 the schedule and the real-cell budget per class (lambda = rate / 1,400 cells/s; reach = ceil(rho lambda W))")
    rows = []
    for name, rate, w in CLASSES:
        lm = lam(rate)
        reach = reach_cells(rate, w)
        rows.append([
            name, f"{rate:,}", f"{lm:.4f}", f"{1000 / lm:.1f}", mean_gap_ms_code(rate), f"{w}",
            f"{lm * w:,.0f}", f"{reach:,}", f"{reach * BODY_ONE / w:,.0f}",
            f"{reach * BODY_ONE / 1024:,.0f}",
        ])
    table(["class", "B/s", "lambda cells/s", "mean gap ms", "code mean_gap_ms", "W s",
           "cells/W", "real cells/W", "real msg B/s max", "real KiB/W"], rows)
    print("real msg B/s max = reach x 1,392 / W: the sustained real throughput one link allows each way; "
          "a window whose real budget is spent sends cover until it rolls")


def section_latency() -> None:
    k = FILE_ROW_CELLS
    kf = cells_for(SHAPED_FRAME_LIMIT)
    q = gamma_quantile(k, P95)
    qf = gamma_quantile(kf, P95)
    q1 = gamma_quantile(1, P95)
    h2(f"T2 time on an unloaded link: k cells = sum of k exponential gaps (Erlang k); "
       f"p95 = chi-square(2k, 0.95)/2 gaps = {q:.3f} gaps at k = {k}, {qf:.3f} at k = {kf}, {q1:.3f} at k = 1")
    rows = []
    for name, rate, w in CLASSES:
        g = 1 / lam(rate)
        reach = reach_cells(rate, w)
        rows.append([
            name, fmt_s(g), fmt_s(q1 * g),
            fmt_s(k * g), fmt_s(q * g),
            fmt_s(kf * g), fmt_s(qf * g),
            "yes" if reach >= kf else "NO",
        ])
    table(["class", "1-cell mean", "1-cell p95",
           f"{k}-cell row mean", f"{k}-cell row p95",
           f"{kf}-cell frame mean", f"{kf}-cell frame p95", f"{kf} <= reach"], rows)
    print(f"{k}-cell row = a 16 KiB file carried inside its row (CC 5.4.3); {kf}-cell frame = the largest row, "
          f"{SHAPED_FRAME_LIMIT:,} B. Unloaded: the row is the only real traffic, the window's budget is unspent; "
          "the first cell waits a full Exp gap (the schedule is memoryless), so the count is k gaps either way")


def section_cost() -> None:
    h2("T3 cover per month each way (30-day month; a shaped link sends at its class rate whatever is queued)")
    cell, wire = SHAPED_CELL_BYTES, SHAPED_CELL_BYTES + WIRE_OVERHEAD_PER_CELL
    rows = []
    for name, rate, w in CLASSES:
        cells_month = rate * MONTH_SECONDS / cell
        cell_b = rate * MONTH_SECONDS
        wire_b = rate * MONTH_SECONDS * wire // cell
        lm = lam(rate)
        reach = reach_cells(rate, w)
        min_cover_share = max(0.0, (lm * w - reach) / (lm * w))
        links = "-" if name == "seat" else f"{wire_b * DEFAULT_MAX_LINKS / GB:,.1f}"
        rows.append([
            name, f"{cells_month / 1e6:,.2f}", f"{cell_b / GB:,.2f}", f"{wire_b / GB:,.2f}",
            f"{min_cover_share:.0%}", f"{wire_b * min_cover_share / GB:,.2f}", links,
        ])
    table(["class", "cells M/mo", "idle link: cover GB (cell bytes)", "idle link: cover GB (wire)",
           "cover share, real budget spent", "min cover GB (wire)", f"x{DEFAULT_MAX_LINKS} links GB (wire)"], rows)
    print("idle link: every cell is cover. Real budget spent: the window carries reach real cells and the rest "
          "is still cover, so the link's bytes never change, only the share that is cover. Wire = cell + 216 B "
          "(26 seal + 107 packet header + 83 proof, mod.rs WIRE_OVERHEAD_PER_CELL). Seat links are counted per "
          "link here; T4 puts them inside a seat's bound")


def seat_share(seats_in_force: int) -> int:
    """book.rs seat_share: the other seats in force, at most SEAT_SHARE_MAX."""
    return min(max(seats_in_force - 1, 0), SEAT_SHARE_MAX)


def link_wire_gb(rate: int) -> float:
    return rate * MONTH_SECONDS * (SHAPED_CELL_BYTES + WIRE_OVERHEAD_PER_CELL) // SHAPED_CELL_BYTES / GB


def section_split() -> None:
    h2(f"T4 a seat's {DEFAULT_MAX_LINKS} shaped links, split (edge 47.5.4): seat share = min(seats - 1, "
       f"{SEAT_SHARE_MAX}), non-seat share = {DEFAULT_MAX_LINKS} - seat share")
    seat_gb = link_wire_gb(33_000)
    server_gb = link_wire_gb(7_000)
    rows = []
    for m in [1, 2, 3, 4, 5, 6, 8, 10, 12, 20]:
        share = seat_share(m)
        people = DEFAULT_MAX_LINKS - share
        before = (m - 1) * seat_gb + DEFAULT_MAX_LINKS * server_gb
        after = share * seat_gb + people * server_gb
        full = "yes" if share == m - 1 else f"no: {share} of {m - 1}"
        split = "can strand a seat" if m >= SEAT_SHARE_MAX + 2 else "complete"
        rows.append([m, share, people, full, split, f"{before:,.0f}", f"{after:,.0f}"])
    table(["seats in force", "seat links", "non-seat links", "every seat pair shaped",
           "shaped seat graph (first come)", "worst GB/mo each way, 47.5.3", "worst GB/mo each way, split"], rows)
    print(f"worst GB = seat links x {seat_gb:,.1f} (seat, wire) + non-seat links x {server_gb:,.1f} (server, "
          "the highest class a non-seat peer can agree with a seat); 47.5.3 had seat links outside the bound, "
          f"so a seat's shaped links were unbounded (seats - 1 + {DEFAULT_MAX_LINKS}). "
          f"A seat pair past the share stays linked UNSHAPED, not cut. Slots go first come, so from "
          f"{SEAT_SHARE_MAX + 2} seats the shaped seat graph can split: {SEAT_SHARE_MAX + 1} seats that met first "
          f"fill each other's {SEAT_SHARE_MAX} slots, and a later seat finds every one full and gets no shaped "
          "seat link at all (its rows still flow unshaped). A rule for WHICH seats pair (each seat's ring "
          "neighbours) would keep it connected; not needed at three seats. "
          "A non-seat peer past its share is answered off: its link stays up unshaped and every row, chat and "
          "relay on it is still served; the referral to a peer with free slots is CIRISEdge#1108")


def contact_reserve(rate: int, window_s: int) -> int:
    """shaper.rs Agreement::contact_reserve: the budget's cells sync leaves to contact."""
    return min(CONTACT_RESERVE_CELLS, reach_cells(rate, window_s) // CONTACT_RESERVE_SHARE)


def section_long_sync() -> None:
    h2("T5 a long sync and a message behind it: the sync spends its allowance at the full cell rate, then waits for the window")
    row = cells_for(SIGNED_ROW_BYTES)
    rows = []
    for name, rate, w in CLASSES:
        reach, l = reach_cells(rate, w), lam(rate)
        keep = contact_reserve(rate, w)
        rows.append([
            name,
            f"{reach:,}",
            fmt_s(reach / l),
            fmt_s(w - reach / l),
            f"{keep}",
            f"{keep // row}",
            fmt_s(row / l),
            f"{(reach - keep) // row:,}",
            f"{(reach - keep) / row / w * 3600:,.0f}",
        ])
    table(["class", "budget cells/W", "spent after", "then silent for", "kept for contact",
           "= messages/W", "a message's wait", "sync rows/W", "sync rows/h"], rows)
    print(f"a message and a sync row are {SIGNED_ROW_BYTES:,} B = {row} cells. Without the reserve a message that "
          "comes once the budget is spent waits out the silent time; with it, its own cells")


def main() -> None:
    self_check()
    print("CIRISEdge shaped tier, edge 47.7.0 (model revision 2026-12-23); closed-form, no random draws")
    section_constants()
    section_schedule()
    section_latency()
    section_cost()
    section_split()
    section_long_sync()


if __name__ == "__main__":
    main()
