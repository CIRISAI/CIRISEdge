#!/usr/bin/env python3
"""CIRISEdge calls beyond one room: a deterministic model of rooms nested in rooms.

Run with ``python3 -I tools/models/call_cells.py``. Standard library only; no
network, no cargo, no files written, no random draws: every placement is a
SHA-256 of a counter, so two runs print the same bytes.

The document that reads these tables is ``FSD/CALL_CELLS_MODEL.md``. Each
constant is copied from the code or from the Constitution, with its source
beside it; a figure that is neither is marked ASSUMED.

The question. A call is to hold 100,000 people: each shown as a dot, and any
subset a viewer chooses shown in full. Which structure keeps every cost that
one device pays independent of the number of people, when the only thing all
devices share is what the kernel gives them identically, the room's member list?

Three structures are compared:

  ONE    one room, every member takes every sender (the shape the code has
         today, with its limits lifted).
  CHOSEN one room, a viewer takes the senders it chooses (CC 5.3.3.9 as
         written), each sender's presence its own signed stream.
  CELLS  rooms nested in rooms. The member list is cut into cells of at most
         CAP members by the leading digits of a hash of each member's id; a
         cell with a fast member sends one batched picture of its members
         upward; cells group in fours or nines, so that a picture of pictures
         has the shape of one picture, and so on to the root.
"""
from __future__ import annotations

import hashlib
import math
from bisect import bisect_left

# --------------------------------------------------------------------------
# Given: the chunk and the link (edge next/48)
# --------------------------------------------------------------------------
HEADER_LEN = 52                 # src/call/wire.rs HEADER_LEN
TAG_LEN = 16                    # src/call/wire.rs TAG_LEN
TRAILER_LEN = 72                # src/call/wire.rs TRAILER_LEN (source_ms 8 + Ed25519 signature 64)
CHUNK_OVERHEAD = HEADER_LEN + 2 * TAG_LEN + TRAILER_LEN   # src/call/wire.rs CHUNK_OVERHEAD = 156
BASE_FRAME_BUDGET = 401 - CHUNK_OVERHEAD                  # src/call/wire.rs BASE_FRAME_BUDGET = 245
LINK_SEAL = 26                  # src/mesh/shape/mod.rs SEAL_OVERHEAD (the per-frame link seal)
RNS_FIXED = 1 + 19 + 48         # src/mesh/rns.rs link_mdu_of: IFAC 1, header 19, token 48
RNS_BLOCK = 16                  # src/mesh/rns.rs link_mdu_of: padded to 16, one byte of padding at least
IP_UDP = 28                     # IPv4 20 + UDP 8
BASE_DATAGRAM = 401             # src/call/wire.rs BASE_CHUNK_PLAINTEXT: what the datagram lane carries at MTU 500
DIRECT_DATAGRAM = 1_297         # the same at MTU 1,400 (src/mesh/rns.rs DIRECT_LINK_MTU): 1,327 less the seal and 4
PART_OVERHEAD = 15              # src/call/parts.rs PART_OVERHEAD, the first sending (4 fewer than a repeat)
LARGE_FRAME_BUDGET = 8 * 1024   # src/call/wire.rs LARGE_FRAME_BUDGET: one chunk, one signature

# Given: presence (CIRISConstitution v1.0-rc25, CC 5.3.3.3 and CC 5.3.3.9)
PRESENCE_FRAME = 176            # CC 5.3.3.3: 48 bytes of palette + 128 of pixels, 16 x 16 in 16 colours
PRESENCE_PIXELS = 16 * 16
PRESENCE_MIN_EVERY_S = 5        # CC 5.3.3.9: a frame at least once every 5 seconds
PRESENCE_MAX_PER_10S = 20       # CC 5.3.3.9: at most 20 in any 10 seconds (and 5 in any 1 second)

# Given: the call's control plane and limits (edge next/48)
BINDING_BYTES = 3_373 + 170     # CC 5.3.3.5: composite signature 3,373 + the body (ids, codec map, nonce)
BINDING_EVERY_S = 10            # src/call/auth.rs BINDING_REANNOUNCE_MS
OFFER_BYTES = 64 + 120          # src/call/tree/room.rs: OFFER body 64 + seal and headers, no ancestors
OFFER_EVERY_S = 1               # src/call/tree/room.rs OFFER_EVERY_MS
MAX_ATTENDEES = 16              # src/call/core.rs MAX_ATTENDEES
MAX_CHILDREN = 15               # src/call/recv.rs MAX_CHILDREN
MAX_DEPTH = 3                   # src/call/tree/mod.rs TreeConfig::max_depth
COMMIT_FRACTION_PM = 650        # src/call/tree/mod.rs commit_fraction: the share of a line a relay promises
MLS_SPACING_S = 2               # src/mesh/wire/mls.rs MLS_CALL_SPACING_MS
SNAPSHOT_FIELD_MAX = 1 << 26    # src/rooms/mls/group.rs MAX_SNAPSHOT_FIELD (64 MiB)

# Given: the group key (suite 0x004D; sizes computed from the primitives, not measured)
XWING_PK = 1_216                # X-Wing public key
LEAF_BYTES = 6_400              # leaf: X-Wing key 1,216 + a vouch statement of about 5 KB (src/rooms/mls/leaf.rs)
PARENT_BYTES = 1_250            # a parent node of the ratchet tree
PATH_LEVEL_BYTES = XWING_PK + 1_170   # one level of a Commit's path: a key + one HPKE ciphertext

# Given: media rates
PICTURE_BPS = 500_000           # CIRISEdge#1322: 640 x 360 at 15 pictures a second, measured on desktop apps
PICTURE_W, PICTURE_H = 640, 360
PICTURE_FPS = 15
AUDIO_BPS = 24_000              # FSD/CIRIS_MESH.md section 2.1 (Opus)

# Given by the Constitution's own model (formal/alm/alm_model.py): three lines, in bytes a second
LINES = (("cellular", 62_500), ("wifi", 625_000), ("home", 2_500_000))
MODEL_FLOOR_BPS = 32            # formal/alm: "colour and a blink at 1 fps"

# ASSUMED
STAY_S = 1_800                  # ASSUMED: a member stays half an hour
VERIFY_US = 150                 # ASSUMED: one Ed25519 check on a phone, microseconds (CEWP media.rs, FRONTIER)
TAKEOVER_S = 2                  # ASSUMED: a standby takes a duty over after this silence (the tree's first retry)
VIEW_EVERY_S = 1                # ASSUMED: a batched picture of batched pictures is renewed each second
UPLINKS_MBPS = (10, 20, 50)     # ASSUMED: what a fast member can send

ROOMS = (16, 100, 1_000, 10_000, 100_000)

# The two targets of the release: a class of 50 whose teacher shows everybody, and one slow phone's stream to 100
SMALL_LAYER_BPS = 50_000        # docs/FEDERATION_SCALING_MODEL.md: the base layer, about 50 kbit/s
MAX_LINKS = 64                  # src/call/recv.rs MAX_LINKS: links one call receives on
PROVISIONAL_S = 10              # src/call/tree/room.rs PROVISIONAL_MS: a publisher sends a linked member that has not chosen
CLASS, STREAM = 50, 101         # the class with its teacher; the phone and its hundred viewers
LINKED = (16, CLASS, STREAM, 256, 1_000, 10_000)
CONTACTS = (1, 2, 3)            # links a member keeps into each part beside its own, at every level of the cut
FANS = (4, 6, 10)               # ASSUMED: copies of the phone's stream one viewer can send on
SHOWN_BY_A_STUDENT = 3          # ASSUMED: a student shows the teacher in full and this many others small

# How the list is cut: (name, digits of the hash count in this base, a cell holds at most, a level every so many digits)
# A batch of 4 is two by two and of 9 three by three: a picture of such pictures has the shape of one.
SHAPES = (
    ("fours, cells of 4", 4, 4, 1),
    ("fours, cells of 16", 4, 16, 1),
    ("fours, cells of 16, levels of 16", 4, 16, 2),
    ("nines, cells of 9", 9, 9, 1),
    ("nines, cells of 16", 9, 16, 1),
    ("halves, cells of 16, levels of 4", 2, 16, 2),
)
MAIN = SHAPES[1]                # the tables that do not sweep the shape count this one


def on_air(plaintext: int) -> int:
    """Bytes of one datagram on the wire for `plaintext` bytes handed to the link."""
    return RNS_FIXED + RNS_BLOCK * math.ceil((plaintext + 1) / RNS_BLOCK) + IP_UDP


def chunk_on_air(media: int) -> int:
    return on_air(media + CHUNK_OVERHEAD + LINK_SEAL)


def parts_on_air(media: int, datagram: int) -> int:
    """Bytes on the wire of one chunk of `media` bytes divided for a link whose datagrams carry `datagram`."""
    whole = media + CHUNK_OVERHEAD
    each = datagram - PART_OVERHEAD
    full, rest = divmod(whole, each)
    total = full * on_air(datagram + LINK_SEAL)
    if rest:
        total += on_air(rest + PART_OVERHEAD + LINK_SEAL)
    return total


# How a picture travels: (name, bits a second on the wire, signatures a second)
def picture_modes() -> list[tuple[str, float, float]]:
    per_s = PICTURE_BPS / 8
    frame = per_s / PICTURE_FPS
    assert frame <= LARGE_FRAME_BUDGET
    old = per_s / BASE_FRAME_BUDGET
    return [
        ("with a node up to 47.8.0 in the call: 245 bytes a chunk", old * chunk_on_air(BASE_FRAME_BUDGET) * 8, old),
        ("a picture a chunk, divided for a link at MTU 500", PICTURE_FPS * parts_on_air(int(frame), BASE_DATAGRAM) * 8,
         PICTURE_FPS),
        ("a picture a chunk, divided for a direct link at MTU 1,400",
         PICTURE_FPS * parts_on_air(int(frame), DIRECT_DATAGRAM) * 8, PICTURE_FPS),
    ]


PIC_WIRE_BPS = picture_modes()[1][1]    # the tables count a call of current nodes on the smallest link
PIC_CHECKS = picture_modes()[1][2]


def fmt_rate(bps: float) -> str:
    if bps >= 1e9:
        return f"{bps / 1e9:,.1f} Gbit/s"
    if bps >= 1e6:
        return f"{bps / 1e6:,.1f} Mbit/s"
    return f"{bps / 1e3:,.0f} kbit/s"


def fmt_bytes(b: float) -> str:
    if b >= 1e9:
        return f"{b / 1e9:,.1f} GB"
    if b >= 1e6:
        return f"{b / 1e6:,.1f} MB"
    if b >= 1e3:
        return f"{b / 1e3:,.0f} KB"
    return f"{b:,.0f} B"


def table(title: str, head: list[str], rows: list[list[str]], note: str = "") -> None:
    print(f"\n### {title}\n")
    width = [max(len(head[i]), *(len(r[i]) for r in rows)) for i in range(len(head))]
    print("| " + " | ".join(h.ljust(width[i]) for i, h in enumerate(head)) + " |")
    print("|" + "|".join("-" * (w + 2) for w in width) + "|")
    for r in rows:
        print("| " + " | ".join(c.ljust(width[i]) for i, c in enumerate(r)) + " |")
    if note:
        print("\n" + note)


def t0() -> None:
    rows = [[n, fmt_rate(b), f"{b / PICTURE_BPS:.2f}", f"{c:,.0f}"] for n, b, c in picture_modes()]
    table(
        f"T0. One picture of {fmt_rate(PICTURE_BPS)} on the wire",
        ["how it travels", "on the wire", "times the media", "signatures a second"],
        rows,
        "The tables below count the middle row.",
    )


# --------------------------------------------------------------------------
# T1: one presence frame, and how many senders a line takes
# --------------------------------------------------------------------------
def t1() -> None:
    frame = chunk_on_air(PRESENCE_FRAME)
    floor = frame / PRESENCE_MIN_EVERY_S
    top = frame * PRESENCE_MAX_PER_10S / 10
    rows = [
        ["the Constitution's model", f"{MODEL_FLOOR_BPS}", *(f"{b // MODEL_FLOOR_BPS:,}" for _, b in LINES)],
        ["the frame alone, 1 in 5 s", f"{PRESENCE_FRAME / PRESENCE_MIN_EVERY_S:.1f}",
         *(f"{int(b / (PRESENCE_FRAME / PRESENCE_MIN_EVERY_S)):,}" for _, b in LINES)],
        ["on the wire, 1 in 5 s", f"{floor:.1f}", *(f"{int(b / floor):,}" for _, b in LINES)],
        ["on the wire, 2 a second", f"{top:.1f}", *(f"{int(b / top):,}" for _, b in LINES)],
    ]
    table(
        "T1. One sender's presence, and the senders a line takes",
        ["rate counted", "bytes/s a sender", *(f"{n} ({fmt_rate(b * 8)})" for n, b in LINES)],
        rows,
        f"One frame is {PRESENCE_FRAME} bytes of picture in a chunk of {PRESENCE_FRAME + CHUNK_OVERHEAD}, "
        f"{frame} bytes on the wire: {frame / PRESENCE_FRAME:.1f} times the picture. "
        "Every frame is one signature to check.",
    )


# --------------------------------------------------------------------------
# T2: one room of N, what one member pays
# --------------------------------------------------------------------------
def tree_bytes(n: int) -> int:
    return n * (LEAF_BYTES + PARENT_BYTES)


def commit_bytes(n: int) -> int:
    return math.ceil(math.log2(max(n, 2))) * PATH_LEVEL_BYTES + LEAF_BYTES + PARENT_BYTES + 12_000


def t2() -> None:
    frame = chunk_on_air(PRESENCE_FRAME)
    rows = []
    for n in ROOMS:
        others = n - 1
        dots_bps = others * frame / PRESENCE_MIN_EVERY_S * 8
        checks = others / PRESENCE_MIN_EVERY_S
        bind_bps = others * BINDING_BYTES / BINDING_EVERY_S * 8
        offer_bps = others * OFFER_BYTES / OFFER_EVERY_S * 8
        rows.append([
            f"{n:,}",
            fmt_rate(dots_bps),
            f"{checks:,.0f}",
            fmt_rate(bind_bps),
            fmt_rate(offer_bps),
            fmt_bytes(tree_bytes(n)),
            fmt_bytes(commit_bytes(n)),
        ])
    table(
        "T2. One room: what one member takes in, with every other member sending presence only",
        ["people", "dots, 1 in 5 s", "checks/s", "bindings, each 10 s", "offers, each 1 s", "key tree held = Welcome",
         "one Commit"],
        rows,
        "Dots: each sender's own signed presence stream at the slowest allowed rate. Bindings and offers: as the "
        "code sends them today, to every linked member, whether or not the stream is taken. "
        f"The key tree is stored about 3.6 times larger than this, and a stored field over "
        f"{SNAPSHOT_FIELD_MAX >> 20} MiB is not restored after a restart: that is passed near "
        f"{int(SNAPSHOT_FIELD_MAX / 3.6 / (LEAF_BYTES + PARENT_BYTES)):,} people.",
    )


# --------------------------------------------------------------------------
# The cells: a canonical cut of the member list
# --------------------------------------------------------------------------
def h64(label: bytes, i: int) -> int:
    return int.from_bytes(hashlib.sha256(label + i.to_bytes(8, "big")).digest()[:8], "big")


class Cut:
    """The member list of `n` people cut into cells of at most `cap`.

    A member's place is the first 64 bits of a hash of its id, read as digits in base `base`. A cell is a run
    of leading digits under which at most `cap` members sit while more than `cap` sit under the run one digit
    shorter. The cut is a function of the set alone: whatever the order in which people came, the same cells.
    Every `skip` digits above the cells is a level that batches what is below it: at most base ** skip parts.
    """

    def __init__(self, n: int, base: int, cap: int, skip: int) -> None:
        self.n, self.base, self.cap, self.skip = n, base, cap, skip
        self.ids = sorted(h64(b"member", i) for i in range(n))
        self.cells: list[tuple[tuple[int, ...], int, int]] = []    # (digits, lo, hi): indexes into ids
        self._cut((), 0, 1 << 64, 0, n)
        # level depth -> part (its digits) -> the cells below it as (digits of the cell, size)
        self.levels: dict[int, dict[tuple[int, ...], list[tuple[int, int]]]] = {}
        for path, lo, hi in self.cells:
            d = self.first_level(len(path))
            while d >= 0:
                self.levels.setdefault(d, {}).setdefault(path[:d], []).append((len(path), hi - lo))
                d -= skip

    def first_level(self, depth: int) -> int:
        return ((depth - 1) // self.skip) * self.skip if depth > 0 else 0

    def _cut(self, path: tuple[int, ...], a: int, b: int, lo: int, hi: int) -> None:
        if hi == lo:
            return
        if hi - lo <= self.cap:
            self.cells.append((path, lo, hi))
            return
        at = lo
        for i in range(self.base):
            end = a + (b - a) * (i + 1) // self.base
            nxt = bisect_left(self.ids, end, at, hi) if i + 1 < self.base else hi
            self._cut(path + (i,), a + (b - a) * i // self.base, end, at, nxt)
            at = nxt

    def sizes(self) -> list[int]:
        return [hi - lo for _, lo, hi in self.cells]

    def parts_in(self) -> int:
        return self.base ** self.skip


def cut_of(cuts: dict, n: int, shape: tuple) -> Cut:
    key = (n, shape[0])
    if key not in cuts:
        cuts[key] = Cut(n, shape[1], shape[2], shape[3])
    return cuts[key]


def t3(cuts: dict) -> None:
    rows = []
    for n, shape in [(n, MAIN) for n in ROOMS] + [(100_000, sh) for sh in SHAPES if sh is not MAIN]:
        c = cut_of(cuts, n, shape)
        s = c.sizes()
        small = sum(x for x in s if x <= 2)
        rows.append([
            f"{n:,}", shape[0], f"{len(s):,}", f"{sum(s) / len(s):.1f}", f"{min(s)}", f"{max(s)}",
            f"{100 * small / n:.1f} %", f"{len(c.levels)}", f"{c.parts_in()}",
        ])
    table(
        "T3. The member list cut into cells",
        ["people", "shape", "cells", "mean size", "least", "most", "people in a cell of 1 or 2",
         "levels above the cells", "parts a level batches at most"],
        rows,
        "Computed by placing every member; no average is assumed. \"Halves\" cuts a cell in two and is there to "
        "compare: it fills cells better, and its cells are half tiles.",
    )


def t4(cuts: dict) -> None:
    pixels = PICTURE_W * PICTURE_H
    for shape in (MAIN, SHAPES[3]):
        c = cut_of(cuts, 100_000, shape)
        rows = []
        for d in sorted(c.levels, reverse=True):
            parts = c.levels[d]
            people = [sum(size for _, size in v) for v in parts.values()]
            # a person's place: the cell's place in the part, divided among `cap` places
            worst = max(c.base ** (depth - d) * c.cap for v in parts.values() for depth, _ in v)
            usual = sorted(c.base ** (depth - d) * c.cap for v in parts.values() for depth, _ in v)
            usual = usual[len(usual) // 2]
            side = math.sqrt(pixels / usual)
            shows = ("a tile" if side >= 100 else "a thumbnail" if side >= 24 else
                     "the size of a presence frame" if side >= 12 else "a few pixels" if side >= 2 else "a dot")
            rows.append([
                f"{d}", f"{len(parts):,}", f"{sum(people) / len(people):,.0f}", f"{max(people):,}",
                f"{usual:,}", f"{pixels / usual:,.1f} ({side:.0f} a side)", shows, f"{pixels / worst:,.1f}",
            ])
        table(
            f"T4. The batched pictures of 100,000 people: {shape[0]}",
            ["level (digits)", "pictures at it", "people in one, mean", "most", "places in the picture, usual",
             "pixels a place in 640 x 360", "a person is", "pixels a place, the deepest cell"],
            rows,
            "Each level's picture is made from the parts below it, each part in its own place, so a cell's place in "
            "every picture is fixed by the leading digits of its members' hashes, and people who come and go inside a "
            "cell move nothing outside it. A cell counts as its cap in places, used or not; how they are arranged "
            "is the composer's. One picture at any level costs its taker one picture's rate, whatever the number "
            "of people in it.",
        )


# --------------------------------------------------------------------------
# T5: what one viewer pays, the three structures
# --------------------------------------------------------------------------
def frames_for_dots(c: Cut) -> int:
    """Batched presence frames that show everybody with a pixel or more each: the shallowest level where each
    picture holds at most as many people as a frame has pixels, or the cells themselves."""
    for d in sorted(c.levels):
        people = [sum(size for _, size in v) for v in c.levels[d].values()]
        if max(people) <= PRESENCE_PIXELS:
            return len(people)
    return len(c.cells)


def t5(cuts: dict) -> None:
    frame = chunk_on_air(PRESENCE_FRAME)
    dot_bps = frame / PRESENCE_MIN_EVERY_S * 8
    focus = 6
    rows = []
    for n in ROOMS:
        others = n - 1
        seen = min(others, focus)
        rest = others - seen
        one = others * PIC_WIRE_BPS
        chosen = seen * PIC_WIRE_BPS + rest * dot_bps
        chosen_checks = seen * PIC_CHECKS + rest / PRESENCE_MIN_EVERY_S
        c = cut_of(cuts, n, MAIN)
        room = 1 if rest else 0
        as_picture = (seen + room) * PIC_WIRE_BPS
        frames = frames_for_dots(c) if rest else 0
        as_frames = seen * PIC_WIRE_BPS + frames * dot_bps
        rows.append([
            f"{n:,}", fmt_rate(one), fmt_rate(chosen), f"{chosen_checks:,.0f}",
            fmt_rate(as_picture), f"{(seen + room) * PIC_CHECKS:,.0f}",
            fmt_rate(as_frames), f"{frames:,}", f"{seen * PIC_CHECKS + frames / PRESENCE_MIN_EVERY_S:,.0f}",
        ])
    cross = next(n for n in range(8, 10**6) if (n - 1 - focus) * dot_bps > PIC_WIRE_BPS)
    table(
        f"T5. What one viewer takes in: {focus} people in full and everyone else as dots",
        ["people", "ONE", "CHOSEN", "checks/s", "CELLS, the room as one picture", "checks/s",
         "CELLS, the room as batched frames", "frames", "checks/s"],
        rows,
        f"A picture is {fmt_rate(PIC_WIRE_BPS)} on the wire (T0). CHOSEN: every other sender's own presence "
        f"stream at 1 frame in {PRESENCE_MIN_EVERY_S} s. The room as one picture: the batched picture of the top "
        "level, at a full picture's rate. The room as batched frames: presence frames made by batchers, each "
        f"holding at most {PRESENCE_PIXELS} people, at the same slowest rate. "
        f"Own presence streams cost less than one batched picture up to {cross:,} people; batched frames cost less "
        f"than own streams from the first level on. While a viewer zooms in it takes one picture more. "
        f"The sound of the {focus} is {fmt_rate(focus * AUDIO_BPS)} more in every column.",
    )


# --------------------------------------------------------------------------
# T6: who can batch
# --------------------------------------------------------------------------
def fast_flags(n: int, share_pm: int) -> list[bool]:
    limit = (1 << 64) * share_pm // 1000
    return [h64(b"fast", i) < limit for i in range(n)]


FAST_SHARES = (100, 200, 333, 500)


def t6(cuts: dict) -> None:
    n = 100_000
    order = sorted(range(n), key=lambda i: h64(b"member", i))
    rows = []
    for shape in SHAPES:
        c = cut_of(cuts, n, shape)
        for share_pm in FAST_SHARES:
            fast = fast_flags(n, share_pm)
            none = one = people_none = 0
            for _, lo, hi in c.cells:
                k = sum(1 for j in range(lo, hi) if fast[order[j]])
                if k == 0:
                    none += 1
                    people_none += hi - lo
                elif k == 1:
                    one += 1
            rows.append([
                shape[0], f"{share_pm / 10:.0f} %", f"{100 * none / len(c.cells):.1f} %",
                f"{100 * people_none / n:.1f} %", f"{100 * (none + one) / len(c.cells):.1f} %",
            ])
    table(
        "T6. Cells with nobody fast enough to batch, 100,000 people",
        ["shape", "fast members", "cells with none", "people in them", "cells with fewer than two"],
        rows,
        "Whether a member is fast is drawn apart from its place, so a cell's luck is what the list gives. "
        "A cell with none is taken in by the part above it (T7).",
    )


def duties(c: Cut, fast: list[bool], order: list[int], one_each: bool):
    """Who batches. Returns (duties by member, people each cell batcher batches, most batched pictures a
    level's batcher takes, number of duties, people of cells with nobody fast by how far up they were taken).

    A cell's duty goes to the fast member of the cell ranking first under a hash of the cell and the member.
    A cell with nobody fast is taken in by the part above it: by a fast member there who holds no duty, ranking
    first under a hash of that cell; failing one, by a batcher there who then batches no more than
    MAX_ATTENDEES people; failing that, it goes one part further up.
    A level's duty goes, with `one_each`, to the fast member below that part who holds no duty yet and ranks
    first under a hash of the part; where all hold one, and always without `one_each`, to the first-ranked of
    the batchers below.
    """
    held: dict[int, int] = {}
    load: dict[int, int] = {}
    # part (its digits, a level) -> [batchers below, cells with nobody fast as (digits, size, parts gone up), fast and free]
    groups: dict[tuple[int, ...], list] = {}
    total = 0
    for path, lo, hi in c.cells:
        g = groups.setdefault(path[:c.first_level(len(path))], [[], [], []])
        cands = [order[j] for j in range(lo, hi) if fast[order[j]]]
        if cands:
            key = b"cell" + bytes(path)
            cands.sort(key=lambda m: h64(key, m))
            b = cands[0]
            held[b] = 1
            load[b] = hi - lo
            g[0].append(b)
            g[2].extend(cands[1:])
            total += 1
        else:
            g[1].append((path, hi - lo, 0))
    worst = 0
    taken_at = [0, 0, 0, 0]     # in its own part, one above, higher, nowhere
    for d in sorted(c.levels, reverse=True):
        for part in sorted(k for k in groups if len(k) == d):
            below, lonely, free = groups[part]
            up = groups.setdefault(part[:d - c.skip], [[], [], []]) if d else None
            left = []
            for path, size, hops in sorted(lonely):
                key = b"take" + bytes(path)
                if free:
                    free.sort(key=lambda m: h64(key, m))
                    b = free.pop(0)
                    held[b] = 1
                    load[b] = size
                    below.append(b)
                    total += 1
                else:
                    room = [m for m in below if load.get(m, 0) + size <= MAX_ATTENDEES]
                    if not room:
                        left.append((path, size, hops + 1))
                        continue
                    b = min(room, key=lambda m: h64(key, m))
                    load[b] = load.get(b, 0) + size
                taken_at[min(hops, 2)] += size
            if up is not None:
                up[1].extend(left)
            else:
                taken_at[3] += sum(size for _, size, _ in left)
            if not below and not free:
                continue
            key = b"part" + bytes(part)
            if one_each and free:
                free.sort(key=lambda m: h64(key, m))
                b = free.pop(0)
            elif below:
                b = min(below, key=lambda m: h64(key, m))
            else:
                free.sort(key=lambda m: h64(key, m))
                b = free.pop(0)
            held[b] = held.get(b, 0) + 1
            total += 1
            worst = max(worst, len(below))
            if up is not None:
                up[0].append(b)
                up[2].extend(free)
    return held, load, worst, total, taken_at


def t7(cuts: dict) -> None:
    n = 100_000
    order = sorted(range(n), key=lambda i: h64(b"member", i))
    rows = []
    for shape in SHAPES:
        c = cut_of(cuts, n, shape)
        for share_pm in FAST_SHARES[:3]:
            fast = fast_flags(n, share_pm)
            n_fast = sum(fast)
            naive, _, _, _, _ = duties(c, fast, order, one_each=False)
            spread, load, worst, total, at = duties(c, fast, order, one_each=True)
            loads = [v for v in load.values() if v]
            rows.append([
                shape[0], f"{share_pm / 10:.0f} %", f"{100 * total / n:.1f}", f"{total / n_fast:.2f}",
                f"{max(naive.values())}", f"{max(spread.values())}",
                f"{100 * at[0] / n:.1f} / {100 * at[1] / n:.1f} / {100 * at[2] / n:.2f} / {100 * at[3] / n:.2f} %",
                f"{sum(loads) / len(loads):.1f} / {max(loads)}", f"{worst}",
            ])
    table(
        "T7. The work of the fast members, 100,000 people",
        ["shape", "fast members", "duties per 100 people", "duties per fast member", "most on one, leaders lead on",
         "most on one, one each first",
         "people of cells with nobody fast: taken in at their part / one above / higher / nowhere",
         "people one member batches, mean / most", "most batched pictures a level's batcher takes"],
        rows,
        "A duty is one batched picture to make: of a cell, or of a level's part. \"Leaders lead on\": a level's duty "
        "goes to one of the batchers below it, so the one at the top holds a duty at every level. \"One each "
        "first\": it goes to a fast member below who holds none, while there is one. A cell with nobody fast is "
        f"taken in by a fast member of the part above who holds no duty, or by a batcher there up to "
        f"{MAX_ATTENDEES} people in all, or one part further up. Ranks are a hash of the part and the member, so "
        f"every holder of the same list computes the same. A member who batches {MAX_ATTENDEES} people takes "
        f"{fmt_rate((MAX_ATTENDEES - 1) * PIC_WIRE_BPS)} in, as pictures are sent today.",
    )


def t13() -> None:
    """Six people for a viewer on a narrow line: six pictures, six small layers, or one batched picture."""
    small = SMALL_LAYER_BPS
    def wire(bps: int, datagram: int) -> float:
        return PICTURE_FPS * parts_on_air(int(bps / 8 / PICTURE_FPS), datagram) * 8
    rows = []
    for name, streams, bps in (
        ("six pictures as sent today", 6, PICTURE_BPS),
        ("six small layers, each from its own sender", 6, small),
        ("one batched picture at six small layers' rate", 1, 6 * small),
        ("one batched picture at a full picture's rate", 1, PICTURE_BPS),
    ):
        w = streams * wire(bps, BASE_DATAGRAM)
        rows.append([
            name, f"{streams}", fmt_rate(streams * bps), fmt_rate(w), f"{streams * PICTURE_FPS}",
            fmt_bytes(streams * BINDING_BYTES), "its own sender" if streams == 6 else "the batcher",
            *("yes" if w <= b * 8 else "no" for _, b in LINES[:2]),
        ])
    table(
        "T13. Six people for one viewer",
        ["what is sent", "streams", "media", "on the wire", "checks/s", "bindings to hold", "who signs a person's picture",
         *(f"fits {n}" for n, _ in LINES[:2])],
        rows,
        "A small layer needs the sender to make one; a batched picture needs a fast member who takes the six in "
        "full. The lines are the Constitution's model's (T1), and the sound is not counted.",
    )


# --------------------------------------------------------------------------
# T8: one person comes or goes
# --------------------------------------------------------------------------
def t8(cuts: dict) -> None:
    rows = []
    for n in ROOMS:
        events = 2 * n / STAY_S
        # ONE: every member processes each Commit; Commits are spaced, so events gather
        per_commit = max(1.0, events * MLS_SPACING_S)
        one_commit = commit_bytes(n) + (per_commit - 1) * (LEAF_BYTES + PARENT_BYTES)
        one_welcome = per_commit / 2 * tree_bytes(n)
        one_rebind = (n - 1) * BINDING_BYTES / MLS_SPACING_S * 8 if events * MLS_SPACING_S >= 1 else \
            (n - 1) * BINDING_BYTES * events * 8
        c = cut_of(cuts, n, MAIN)
        s = c.sizes()
        mean = sum(s) / len(s)
        cell_every = STAY_S / (2 * mean)
        # a join splits a cell when it lands in a full one: everybody of that cell is in a new cell
        moved = sum((float(c.base) ** -len(path)) * (hi - lo + 1) for path, lo, hi in c.cells if hi - lo == c.cap)
        rows.append([
            f"{n:,}", f"{events:,.2f}", f"{n:,}", fmt_bytes(one_commit), fmt_bytes(one_welcome), fmt_rate(one_rebind),
            f"{mean:.1f}", f"{cell_every:,.0f} s", fmt_bytes(tree_bytes(c.cap)), f"{moved:.2f}",
        ])
    table(
        "T8. People come and go: who has work to do",
        ["people", "joins + leaves a second", "ONE: members who process each", "one Commit", "Welcomes a Commit",
         "bindings re-sent, each member takes in", "CELLS: members who process each", "a cell changes every",
         "a Welcome at most", "people whose cell changes per join"],
        rows,
        f"ASSUMED: a member stays {STAY_S // 60} minutes. In one room the joins of {MLS_SPACING_S} s go into one "
        "Commit, every member moves to the new key, and every sender sends its binding again under it. In cells "
        f"only the cell of the one who came or went does that ({MAIN[0]}).",
    )


# --------------------------------------------------------------------------
# T9: a batcher goes, and how old a dot is
# --------------------------------------------------------------------------
def t9(cuts: dict) -> None:
    rows = []
    for n in (1_000, 10_000, 100_000):
        c = cut_of(cuts, n, MAIN)
        hops = len(c.levels) + 1
        stale_one = hops * TAKEOVER_S / STAY_S
        stale_two = hops * (TAKEOVER_S / STAY_S) ** 2
        age = hops * VIEW_EVERY_S
        rows.append([
            f"{n:,}", f"{hops}", f"{100 * stale_one:.2f} %", f"{100 * stale_two:.5f} %", f"{age} s",
            *(f"{100 * (1 - (1 - p) ** hops):.1f} %" for p in (0.001, 0.01, 0.05)),
        ])
    table(
        "T9. A batcher leaves; the age of a dot; a stream carried down the same levels",
        ["people", "batchers between a person and the whole-room picture", "dots not renewed, one batcher a part",
         "with two", "oldest a dot can be", "lost end to end at 0.1 % a hop", "at 1 %", "at 5 %"],
        rows,
        f"ASSUMED: a batcher stays as long as anybody ({STAY_S // 60} minutes), a second one takes over after "
        f"{TAKEOVER_S} s of silence, each level renews its picture every {VIEW_EVERY_S} s. A dot not renewed keeps "
        "its last picture; nothing goes dark. Two batchers of one part both send: a viewer takes either. "
        "The loss columns are for a stream passed down level by level with no repair.",
    )


def t10(cuts: dict) -> None:
    """Which cost grows with the room, by structure."""
    n = 100_000
    c = cut_of(cuts, n, MAIN)
    levels = len(c.levels)
    frame = chunk_on_air(PRESENCE_FRAME)
    rows = [
        ["members a device must know", f"{n:,}", f"{n:,}", f"{c.cap} and at most {c.parts_in() * levels} batchers on its path"],
        ["key tree it holds", fmt_bytes(tree_bytes(n)), fmt_bytes(tree_bytes(n)), fmt_bytes(tree_bytes(c.cap))],
        ["dots of everyone", fmt_rate((n - 1) * frame / PRESENCE_MIN_EVERY_S * 8),
         fmt_rate((n - 1) * frame / PRESENCE_MIN_EVERY_S * 8), "one picture"],
        ["signatures to check for the dots, a second", f"{(n - 1) / PRESENCE_MIN_EVERY_S:,.0f}",
         f"{(n - 1) / PRESENCE_MIN_EVERY_S:,.0f}", f"{PIC_CHECKS:,.0f}"],
        ["bindings it is sent", fmt_rate((n - 1) * BINDING_BYTES / BINDING_EVERY_S * 8), "those it takes",
         "those it takes"],
        ["members who re-key when one leaves", f"{n:,}", f"{n:,}", f"{c.cap}"],
        ["who vouches for a dot", "its own sender", "its own sender", "the batchers on its path"],
    ]
    table(
        "T10. 100,000 people: what grows with the room",
        ["what one device pays", "ONE", "CHOSEN", "CELLS"],
        rows,
        "The last row is the price: a batched picture is the word of the members who made it, not of the people in "
        "it. A person's own stream, taken in full, is signed by that person as today.",
    )


def t11() -> None:
    """One stream that everybody watches."""
    rows = []
    for k in (4, 8, MAX_CHILDREN):
        reach3 = sum(k ** i for i in range(1, MAX_DEPTH + 1))
        for n in (1_000, 10_000, 100_000):
            depth = 1
            while sum(k ** i for i in range(1, depth + 1)) < n - 1:
                depth += 1
            relays = math.ceil((n - 1 - k) / k) if n - 1 > k else 0
            rows.append([
                f"{k}", f"{n:,}", f"{depth}", "yes" if depth <= MAX_DEPTH else f"no ({reach3:,} at most)",
                f"{100 * relays / n:.1f} %", fmt_rate(k * PIC_WIRE_BPS),
                *(f"{100 * (1 - (1 - p) ** depth):.1f} %" for p in (0.001, 0.01)),
            ])
    table(
        "T11. One stream that everybody watches",
        ["listeners a relay", "people", "hops", f"within the code's {MAX_DEPTH} hops", "members who relay",
         "each relay sends", "lost at 0.1 % a hop", "at 1 %"],
        rows,
        f"The code allows {MAX_CHILDREN} listeners a relay and {MAX_DEPTH} hops. Loss is without repair.",
    )


def t12() -> None:
    """The room's whole upload: how many pictures each viewer can be sent."""
    rows = []
    for share_pm in (100, 200, 333):
        for up in UPLINKS_MBPS:
            supply = share_pm / 1000 * up * 1e6 * COMMIT_FRACTION_PM / 1000
            rows.append([
                f"{share_pm / 10:.0f} %", f"{up} Mbit/s", f"{supply / PIC_WIRE_BPS:.1f}",
                f"{supply / picture_modes()[2][1]:.1f}", f"{7 * PIC_WIRE_BPS / supply:.1f}",
                f"{2 * PIC_WIRE_BPS / supply:.1f}",
            ])
    table(
        "T12. The room's whole upload: pictures each viewer can be sent",
        ["fast members", "each can send", "pictures a viewer, MTU 500", "on direct links",
         "asked, 6 in full and the room: 7 pictures", "asked, the 6 batched into one: 2 pictures"],
        rows,
        f"Every picture a viewer takes, some member sends. Only fast members relay, and a relay promises "
        f"{COMMIT_FRACTION_PM / 10:.0f} % of its line. The last two columns are what is asked as a multiple of "
        "what the room can send: above 1 it cannot be done, whatever the tree.",
    )


# --------------------------------------------------------------------------
# The two targets of the release: who links to whom, the phone's stream, the class
# --------------------------------------------------------------------------
def spans(c: Cut) -> dict[tuple[int, ...], tuple[int, int]]:
    """Every part of the cut, by its digits: the run of members under it (indexes into the sorted ids)."""
    span: dict[tuple[int, ...], tuple[int, int]] = {}
    for path, lo, hi in c.cells:
        for k in range(len(path) + 1):
            a, b = span.get(path[:k], (lo, hi))
            span[path[:k]] = (min(a, lo), max(b, hi))
    return span


def links_on(c: Cut, contacts: int) -> list[set[int]]:
    """Who links to whom, as a function of the cut alone.

    A member links to every member of its own cell, which is a call as built. At every level above, and for
    each part beside its own there, it links to `contacts` members of that part: the ones whose place in their
    part is what its own place is in its part. A link is one link whichever end names it.
    """
    span = spans(c)
    g: list[set[int]] = [set() for _ in range(c.n)]
    for path, lo, hi in c.cells:
        for i in range(lo, hi):
            g[i].update(j for j in range(lo, hi) if j != i)
            for k in range(len(path)):
                mlo, mhi = span[path[:k + 1]]
                for d in range(c.base):
                    other = span.get(path[:k] + (d,))
                    if d == path[k] or other is None:
                        continue
                    tlo, thi = other
                    at = (i - mlo) * (thi - tlo) // (mhi - mlo)
                    for x in range(min(contacts, thi - tlo)):
                        t = tlo + (at + x) % (thi - tlo)
                        g[i].add(t)
                        g[t].add(i)
    return g


def links_digest(g: list[set[int]]) -> str:
    """The links written down, one line a member (`i:j,k,...`), hashed: what the code's test pins."""
    text = "\n".join(f"{i}:{','.join(str(j) for j in sorted(x))}" for i, x in enumerate(g))
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def whole_room(n: int) -> list[set[int]]:
    return [set(range(n)) - {i} for i in range(n)]


def hops_from(g: list[set[int]], start: int) -> list[int]:
    """Links between `start` and every member; -1 where there is no way."""
    d = [-1] * len(g)
    d[start] = 0
    q = [start]
    for u in q:
        for v in g[u]:
            if d[v] < 0:
                d[v] = d[u] + 1
                q.append(v)
    return d


def middle(v: list[int]) -> int:
    return sorted(v)[len(v) // 2]


def t14(cuts: dict) -> None:
    rows = []
    for n in LINKED:
        c = cut_of(cuts, n, MAIN)
        for k in CONTACTS if n <= 1_000 else CONTACTS[1:2]:
            g = links_on(c, k)
            deg = [len(x) for x in g]
            starts = range(n) if n <= 256 else range(0, n, n // 32)
            hops = [hops_from(g, s) for s in starts]
            assert all(min(d) >= 0 for d in hops), "a member nobody reaches"
            far = max(max(d) for d in hops)
            rows.append([
                f"{n:,}", f"{n - 1:,}", f"{k}", f"{len(c.cells):,}", f"{min(deg)}", f"{middle(deg)}", f"{max(deg)}",
                "yes" if max(deg) <= MAX_LINKS else "no", f"{far}",
                "every member" if n <= 256 else "32 members",
                links_digest(g) if n <= 256 else "",
            ])
    table(
        "T14. Who links to whom when the call is cut into cells",
        ["people", "links each, every pair linked", "contacts", "cells", "links, least", "middle", "most",
         f"within {MAX_LINKS}", "links between the farthest two", "measured from", "the links, hashed"],
        rows,
        "A member links to all of its own cell and, at every level above, to `contacts` members of each part "
        "beside its own: those whose place in their part is what its own place is in its part. The list of "
        "members gives every device the same answer. With 16 people there is one cell, and the links are the "
        f"ones of today. The code takes {MAX_LINKS} links in a call (MAX_LINKS). The last column is what "
        "`src/call/cut.rs` pins in its test: the same members give the code the same links.",
    )


def spread(g: list[set[int]], phone: int, first: int, fan: int, deepest: int) -> list[int]:
    """How deep each member takes the phone's stream; -1: not at all.

    The phone sends `first` copies and everybody else `fan`. In rounds: each member without the stream asks,
    among the members it has a link to that have the stream and a copy left, the least deep and then the first
    in the list; one that is asked by more than it has copies for takes the first in the list. Nobody is
    taken `deepest` deep or deeper than that.
    """
    depth = [-1] * len(g)
    depth[phone] = 0
    left = {phone: first}
    while True:
        asks: dict[int, list[int]] = {}
        for v in range(len(g)):
            if depth[v] >= 0:
                continue
            have = [u for u in g[v] if depth[u] >= 0 and left[u] > 0 and depth[u] < deepest]
            if have:
                asks.setdefault(min(have, key=lambda u: (depth[u], u)), []).append(v)
        if not asks:
            return depth
        for u in sorted(asks):
            for v in sorted(asks[u])[:left[u]]:
                depth[v] = depth[u] + 1
                left[v] = fan
                left[u] -= 1


def t15(cuts: dict) -> None:
    n = STREAM
    c = cut_of(cuts, n, MAIN)
    rows = []
    for name, g in [("one room, every pair linked", whole_room(n))] + [
            (f"the cut, {k} contact{'s' if k > 1 else ''}", links_on(c, k)) for k in CONTACTS]:
        phones = range(n) if name.startswith("the cut") else range(1)    # with every pair linked all are alike
        links = [len(g[p]) for p in phones]
        asked = middle(links)
        row = [name, f"{min(links)}..{max(links)}", f"{min(asked, MAX_LINKS)}",
               fmt_rate(min(asked, MAX_LINKS) * PIC_WIRE_BPS)]
        for fan in FANS:
            today = [sum(1 for d in spread(g, p, 1, fan, MAX_DEPTH) if d > 0) for p in phones]
            free = [spread(g, p, 1, fan, n) for p in phones]
            assert all(min(d) >= 0 for d in free), "a viewer without the stream"
            row += [f"{min(today)}", f"{max(max(d) for d in free)}"]
        rows.append(row)
    table(
        f"T15. One slow phone's stream to {n - 1} viewers, the phone sending one copy",
        ["how the call is linked", "the phone's links", "copies while viewers choose, as built", "that is"]
        + [x for fan in FANS for x in (f"fan {fan}: reached {MAX_DEPTH} deep", f"fan {fan}: deepest viewer")],
        rows,
        f"Every member in turn is the phone; the figures are the worst of them, and the copies are the middle one's. "
        f"As built, a publisher sends every linked member the whole stream until that member has chosen a "
        f"parent, for up to {PROVISIONAL_S} s (PROVISIONAL_MS); a call takes {MAX_LINKS} links, so with every pair "
        f"linked {n - 1 - MAX_LINKS} of the phone's are refused. Fan: the copies one viewer sends on, ASSUMED. "
        f"Reached {MAX_DEPTH} deep: the viewers who have the stream when nobody may be deeper than the code allows "
        f"today (max_depth {MAX_DEPTH}); the deepest viewer is with that limit lifted, everybody reached.",
    )


def t16(cuts: dict) -> None:
    n = CLASS
    c = cut_of(cuts, n, MAIN)
    small = PICTURE_FPS * parts_on_air(int(SMALL_LAYER_BPS / 8 / PICTURE_FPS), BASE_DATAGRAM) * 8
    rows = [[
        "one room, every pair linked", f"{n - 1}", f"{n - 1}", "0", "0", "0", fmt_rate(0),
    ]]
    for k in CONTACTS:
        g = links_on(c, k)
        own, one, two, busiest = [], [], [], []
        for teacher in range(n):
            d = hops_from(g, teacher)
            own.append(sum(1 for x in d if x == 1))
            one.append(sum(1 for x in d if x == 2))
            two.append(sum(1 for x in d if x > 2))
            # a picture comes by the fewest links; of the teacher's links that are that near, the least loaded
            load: dict[int, int] = {}
            for m in range(n):
                if d[m] < 2:
                    continue
                dm = hops_from(g, m)
                near = [u for u in g[teacher] if dm[u] == d[m] - 1]
                u = min(near, key=lambda u: (load.get(u, 0), u))
                load[u] = load.get(u, 0) + 1
            busiest.append(max(load.values()) if load else 0)
        rows.append([
            f"the cut, {k} contact{'s' if k > 1 else ''}", f"{min(own)}..{max(own)}", f"{middle(own)}",
            f"{middle(one)}", f"{max(two)}", f"{middle(busiest)} (at most {max(busiest)})",
            fmt_rate(max(busiest) * small),
        ])
    table(
        f"T16. A class of {n}: the teacher shows all {n - 1}",
        ["how the call is linked", "the teacher's links", "pictures that come over one link", "through one member",
         "through two", "pictures the busiest member passes on", "which it sends at most"],
        rows,
        "Every member in turn is the teacher; the figures are the middle one's and, where said, the worst. A "
        "picture comes to the teacher by the fewest links, and where several of the teacher's links are that "
        f"near, through the one that passes on the fewest. A student's picture is asked for small: "
        f"{fmt_rate(SMALL_LAYER_BPS)} of media, {fmt_rate(small)} on the wire.",
    )


def t17(cuts: dict) -> None:
    n = CLASS
    small = PICTURE_FPS * parts_on_air(int(SMALL_LAYER_BPS / 8 / PICTURE_FPS), BASE_DATAGRAM) * 8
    full = PIC_WIRE_BPS
    links = middle([len(x) for x in links_on(cut_of(cuts, n, MAIN), 2)])

    def cost(name: str, who: str, ln: int, down: float, takes: int, passes_on: int) -> list[str]:
        offers = ln * (1 + passes_on) / OFFER_EVERY_S
        return [name, who, f"{ln}", fmt_rate(down), f"{takes}", f"{offers:,.0f}", fmt_rate(offers * OFFER_BYTES * 8),
                fmt_bytes(ln * n * BINDING_BYTES)]
    rows = [
        cost("as built: every pair linked, every stream taken and passed on", "anybody", n - 1, (n - 1) * full,
             n - 1, n - 1),
        cost("every pair linked, a viewer takes what it shows", "the teacher", n - 1, (n - 1) * small, n - 1, n - 1),
        cost("every pair linked, a viewer takes what it shows", "a student", n - 1,
             full + SHOWN_BY_A_STUDENT * small, 1 + SHOWN_BY_A_STUDENT, 1 + SHOWN_BY_A_STUDENT),
        cost("the cut, 2 contacts, a viewer takes what it shows", "the teacher", links, (n - 1) * small, n - 1, n - 1),
        cost("the cut, 2 contacts, a viewer takes what it shows", "a student", links,
             full + SHOWN_BY_A_STUDENT * small, 1 + SHOWN_BY_A_STUDENT, 1 + SHOWN_BY_A_STUDENT + 4),
    ]
    table(
        f"T17. A class of {n}: what one member takes in, and what the call's own traffic costs it",
        ["the call", "who", "links", "pictures it takes in", "streams it takes", "offers it sends a second",
         "that is", "bindings it is sent when it joins"],
        rows,
        f"A student shows the teacher in full and {SHOWN_BY_A_STUDENT} others small (ASSUMED); on the cut it also "
        f"passes on up to 4 small pictures for the teacher (T16). A member offers its own stream and every stream "
        f"it passes on to each of its links once a second (OFFER_EVERY_MS), {OFFER_BYTES} bytes each, and a member "
        "that relays passes on every stream it takes. A new link is sent every binding its other end holds "
        f"({BINDING_BYTES:,} bytes each), so a joiner is sent each of the {n} once per link. The sound is not counted.",
    )


def self_check() -> None:
    assert CHUNK_OVERHEAD == 156 and BASE_FRAME_BUDGET == 245
    assert chunk_on_air(PRESENCE_FRAME) == 464, chunk_on_air(PRESENCE_FRAME)
    # the Constitution's model, replayed: formal/alm ten_thousand_live_on_wifi and the two beside it
    assert 625_000 // MODEL_FLOOR_BPS == 19_531 and 62_500 // MODEL_FLOOR_BPS == 1_953
    # the cut is a function of the set: another order of arrival, the same cells
    # the cut is a function of the set: take one member away and put it back, the same cells; and every cell
    # holds at least one and at most the cap, and every member is in exactly one
    for _, base, cap, skip in SHAPES:
        a = Cut(2_000, base, cap, skip)
        assert all(1 <= hi - lo <= cap for _, lo, hi in a.cells) and sum(a.sizes()) == 2_000
        assert all(len(v) <= base ** skip for d in a.levels for v in [set(p[:d + skip] for p, _, _ in a.cells
                   if p[:d] == part) for part in a.levels[d]])
        b = Cut.__new__(Cut)
        b.n, b.base, b.cap, b.skip, b.cells = 2_000, base, cap, skip, []
        b.ids = sorted(reversed(a.ids))
        b._cut((), 0, 1 << 64, 0, 2_000)
        assert a.cells == b.cells
    # the links are a function of the cut: one link whichever end names it, every cell whole, and with one
    # cell they are the links of today
    for n in (16, CLASS, STREAM):
        c = Cut(n, MAIN[1], MAIN[2], MAIN[3])
        g = links_on(c, 2)
        assert all(i in g[j] for i in range(n) for j in g[i]) and all(i not in g[i] for i in range(n))
        assert all(j in g[i] for _, lo, hi in c.cells for i in range(lo, hi) for j in range(lo, hi) if i != j)
        assert n > MAIN[2] or g == whole_room(n)


def main() -> None:
    self_check()
    print("# Calls beyond one room: tables of tools/models/call_cells.py")
    cuts: dict = {}
    t0()
    t1()
    t2()
    t3(cuts)
    t4(cuts)
    t5(cuts)
    t6(cuts)
    t7(cuts)
    t8(cuts)
    t9(cuts)
    t10(cuts)
    t11()
    t12()
    t13()
    t14(cuts)
    t15(cuts)
    t16(cuts)
    t17(cuts)


if __name__ == "__main__":
    main()
