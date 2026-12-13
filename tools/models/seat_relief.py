#!/usr/bin/env python3
"""Seat relief down to referral-only: a model and its limits (CIRISEdge #1108).

Run with ``python3 -I tools/models/seat_relief.py``. Standard library only; no
network, no cargo, no files written. Sections A-F are closed-form; the
discrete-event simulation (section S, N = 10,000 nodes, 48 simulated hours)
draws from one seeded ``random.Random``, so two runs print the same tables.
Peak memory is a few tens of MB; run time is a few tens of seconds.

The document that reads these tables is ``tools/models/SEAT_RELIEF_REPORT.md``
(edge v47.4.1, 4060272a, 2026-12-13). Each constant is tagged with its source:
[CC x.y] Constitution text as relayed in the brief; [#935] the rendezvous
homing issue; [edge path] the code at v47.4.1; [assumption] this model's own
choice, listed in the report's parameter table. To change an assumption, edit
it here and re-run.

Three proxy-walk designs are compared in section A:
  W0  sideways random walk: the proxy asks F known eligible peers per step;
  W1  directed walk: the row's author node, then k custodians ranked by
      rendezvous hash H(row || peer) over the standing home/server set;
  W2  holder referral: the seat answers a Want with up to 3 holders taken
      from the holding claims it holds (CC 6.1.5.1), as root DNS answers a
      name with the servers that hold it, and never with the row.
W1 and W2 are proposals of this model, not CC text.
"""
from __future__ import annotations

import bisect
import heapq
import math
import random
import sys

sys.dont_write_bytecode = True

SEED = 20261213

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
SLOTS = 8                     # [CC 5.4.3] [edge src/mesh/shape/book.rs DEFAULT_MAX_LINKS] shaped links per node
MAX_REFERRALS = 3             # [CC 5.4.3] [edge src/mesh/shape/mod.rs MAX_REFERRALS]
MAX_REFERRAL_BYTES = 96 * 1024  # [edge src/mesh/shape/mod.rs MAX_REFERRAL_BYTES]
K_HOME = 2                    # [#935] homes on the top k = 2; used here as the proxies a device homes on
UPSTREAM = K_HOME             # a node's own upstream links come out of its own 8
SERVE_SLOTS = SLOTS - UPSTREAM  # slots an eligible node can give to others [inference]
HANDSHAKE_TIMEOUT_S = 15.0    # [edge src/mesh/peer.rs DEFAULT_HANDSHAKE_TIMEOUT_MS]
ROUND_S = 30.0                # [edge src/mesh/replicate.rs readvertise_ms default] one round
READV_MAX_S = 600.0           # [edge replicate.rs readvertise_max_ms]
READV_SLICE = 4_096           # [edge replicate.rs readvertise_slice]
RATE_SEAT = 33_000            # [edge src/mesh/shape/mod.rs RATE_SEAT] bytes/s, seat class
RHO = 0.5                     # [edge src/mesh/shape/mod.rs DEFAULT_RHO_MILLI] real-cell share

FRAC_HOME = 0.30              # [assumption] homes + servers; the rest are phones
ANON = 0.05                   # [assumption] anonymous identities; relay nothing [CC 5.4.3]
HOME_MTBF_H = 7 * 24.0        # [assumption]
HOME_MTTR_H = 2.0             # [assumption]
PHONE_ON_H = 8.0              # [assumption] mean charging-on-unmetered-Wi-Fi spell [CC: phone relays only then]
PHONE_OFF_H = 16.0            # [assumption]
DIAL_S = 2.0                  # [assumption] RNS link + sealed Hello when the peer answers
T_REPORT_S = 600.0            # [assumption] how often a node's self-report (slots, dials) refreshes at a referrer

ROWS_PER_NODE = 12            # [assumption] live federation rows per node
ROW_BYTES = 4_096             # [assumption] mean signed federation row (hybrid signature)
ROW_WRITES_DAY = 4            # [assumption] federation row writes per node per day
FETCH_PER_H = 30              # [assumption] federation rows a node fetches per hour
HELD_ROWS = 2_000             # [assumption] distinct non-own rows a node holds (fetched once, kept)
ZIPF_S = 1.0                  # [assumption] global popularity exponent (pessimistic: real interest is social-local)

SEAT_CORES = 8                # [assumption]
C_REFERRAL_S = 2.0e-3         # [assumption, composed: link+E1 seal ~0.8 ms, Hello verify + standing read ~0.7 ms,
                              #  encode 3 cached entries + ~70 RNS packets ~0.5 ms]
REFERRAL_BYTES = 3 * (5_500 + 4_000) + 6   # [assumption] 3 x (key record + route row), within MAX_REFERRAL_BYTES
C_HEAD_S = 1.5e-3             # [assumption] one signed-snapshot head answer incl. link setup (no standing link)
C_MAYRECV_S = 10e-6           # [assumption] one MayReceive store question (cached)
NIC_BYTES_S = 125e6           # [assumption] 1 Gb/s seat uplink

NS = [1_000, 10_000, 100_000, 1_000_000]
SEATS = [1, 3, 9]

assert REFERRAL_BYTES <= MAX_REFERRAL_BYTES


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def table(headers: list[str], rows: list[list]) -> None:
    widths = [max(len(str(h)), *(len(str(r[i])) for r in rows)) for i, h in enumerate(headers)]
    print("  ".join(str(h).rjust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(str(c).rjust(w) for c, w in zip(r, widths)))


def h1(t: str) -> None:
    print("\n" + "=" * 78 + "\n" + t + "\n" + "=" * 78)


def h2(t: str) -> None:
    print("\n-- " + t)


def pct(x: float, d: int = 1) -> str:
    return f"{100 * x:.{d}f}%"


def sci(x: float) -> str:
    if x == 0:
        return "0"
    if x >= 1e6 or x < 1e-2:
        return f"{x:.1e}"
    return f"{x:,.2f}" if x < 100 else f"{x:,.0f}"


def fmt_n(n: float) -> str:
    if n == math.inf:
        return "inf"
    if n >= 1e9:
        return f"{n / 1e9:.1f}G"
    if n >= 1e6:
        return f"{n / 1e6:.1f}M"
    if n >= 1e3:
        return f"{n / 1e3:.0f}k"
    return f"{n:.0f}"


def phone_elig() -> float:
    return PHONE_ON_H / (PHONE_ON_H + PHONE_OFF_H)


def home_up() -> float:
    return HOME_MTBF_H / (HOME_MTBF_H + HOME_MTTR_H)


def eligible_fraction(frac_home: float = FRAC_HOME, phone_on: float | None = None) -> float:
    """Share of nodes offering relay at a random instant (CC 5.4.3 eligibility, before free slots)."""
    p = phone_elig() if phone_on is None else phone_on
    return (1 - ANON) * (frac_home * home_up() + (1 - frac_home) * p)


def slot_util(e: float, d: int = K_HOME) -> float:
    """Demand d homing links per node over SERVE_SLOTS per eligible node."""
    return d / (SERVE_SLOTS * e)


def zipf_bins(r: int, s: float):
    """(probability of one row, count of rows) bins for Zipf over r ranks."""
    exact = min(r, 2_000)
    pts = [(i, 1) for i in range(1, exact + 1)]
    if r > exact:
        lo = exact + 1
        nb = 1_500
        ratio = (r / lo) ** (1 / nb)
        a = float(lo)
        while a <= r:
            b = min(r + 1.0, a * ratio)
            cnt = int(b) - int(a)
            if cnt > 0:
                mid = math.sqrt(a * b)
                pts.append((mid, cnt))
            a = b if b > a + 1 else a + 1
    hsum = sum(c * i ** -s for i, c in pts)
    return [(i ** -s / hsum, c) for i, c in pts]


# --------------------------------------------------------------------------
# A. The proxy pull walk
# --------------------------------------------------------------------------
def holder_frac(z: float, held: float, n: int, k: int) -> float:
    return min(1.0, 1 - math.exp(-held * z) + k / n)


def walk_random(n: int, asks: int, dead: float, k: int = 3, s: float = ZIPF_S,
                proxy_clients: float = 3.0):
    """W0: request-weighted (local hit, find within `asks` sideways asks, mean asks per miss)."""
    bins = zipf_bins(n * ROWS_PER_NODE, s)
    local = found = cost = 0.0
    m_proxy = HELD_ROWS * (1 + proxy_clients)
    for z, c in bins:
        w = z * c
        q = holder_frac(z, HELD_ROWS, n, k)
        ql = holder_frac(z, m_proxy, n, k)
        p = (1 - dead) * q
        miss_local = 1 - ql
        f = 1 - (1 - p) ** asks
        local += w * ql
        found += w * miss_local * f
        # expected asks = sum_{j<asks} (1-p)^j
        cost += w * miss_local * ((1 - (1 - p) ** asks) / p if p > 0 else asks)
    miss = 1 - local
    return local, (local + found), cost / miss if miss > 0 else 0.0


A_AUTHOR = (FRAC_HOME * home_up() + (1 - FRAC_HOME) * phone_elig())  # [assumption] author answers while up / charging
A_CUSTODIAN = home_up()       # custodians are homes/servers (section E says why)


def walk_directed(k: int, fan: int, view_dead: float = 0.002) -> tuple[float, float]:
    """W1 for one miss: ask the author, then up to `fan` HRW custodians. (find, mean asks)."""
    miss = 1.0
    asks = 0.0
    asks += 1
    miss *= 1 - A_AUTHOR
    for j in range(min(fan, k)):
        asks += miss
        miss *= 1 - A_CUSTODIAN * (1 - view_dead)
    return 1 - miss, asks


def walk_holder_referral(k: int, claim_dead: float = 0.002) -> tuple[float, float]:
    """W2 for one miss: one seat ask returns min(3,k) holders; ask them in turn."""
    miss = 1.0
    asks = 1.0
    for j in range(min(MAX_REFERRALS, k)):
        asks += miss
        miss *= 1 - A_CUSTODIAN * (1 - claim_dead)
    return 1 - miss, asks


def section_a() -> None:
    h1("A. The proxy pull walk")
    e = eligible_fraction()
    print(f"eligible fraction e = {e:.3f}; held rows per node {HELD_ROWS}; rows per node {ROWS_PER_NODE}; Zipf s {ZIPF_S}")
    print(f"author answers {pct(A_AUTHOR)}; a home custodian answers {pct(A_CUSTODIAN, 2)}")
    h2("A1. W0 sideways random walk: served at the proxy, found within A asks (request-weighted), dead-on-arrival 2%")
    rows = []
    for n in NS:
        r = [fmt_n(n)]
        loc, f3, _ = walk_random(n, 3, 0.02)
        r.append(pct(loc))
        for a in (3, 6, 12, 30):
            _, f, c = walk_random(n, a, 0.02)
            r.append(pct(f))
        _, f6, c6 = walk_random(n, 6, 0.02)
        r.append(f"{c6:.2f}")
        rows.append(r)
    table(["N", "local", "A=3", "A=6", "A=12", "A=30", "asks/miss @6"], rows)
    h2("A2. W0 sensitivity to Zipf s at A = 6 (found, request-weighted)")
    rows = []
    for n in NS:
        rows.append([fmt_n(n)] + [pct(walk_random(n, 6, 0.02, s=s)[1]) for s in (0.8, 1.0, 1.2)])
    table(["N", "s=0.8", "s=1.0", "s=1.2"], rows)
    h2("A3. Directed walks for one miss (N-independent): W1 author + HRW custodians, W2 seat holder referral")
    rows = []
    for k in (1, 2, 3, 4, 5):
        f1, a1 = walk_directed(k, 3)
        f2, a2 = walk_holder_referral(k)
        rows.append([k, pct(f1, 4), f"{a1:.2f}", pct(f2, 4), f"{a2:.2f}"])
    table(["custodians k", "W1 find", "W1 asks", "W2 find", "W2 asks (incl. seat)"], rows)
    h2("A4. Proposed bound: depth <= 2 (author, then custodians), fan-out <= 3, total asks <= 4 sideways + 1 seat")
    rows = []
    for n in NS:
        loc, _, _ = walk_random(n, 0, 0.02)
        f1, a1 = walk_directed(3, 3)
        f2, a2 = walk_holder_referral(3)
        after_w1 = 1 - f1
        req_found = loc + (1 - loc) * f1
        req_found_w2 = loc + (1 - loc) * (f1 + after_w1 * f2)
        seat_frac = (1 - loc) * after_w1
        rows.append([fmt_n(n), pct(loc), pct(req_found, 4), pct(req_found_w2, 6), f"{(1 - loc) * a1:.2f}", pct(seat_frac, 4)])
    table(["N", "served local", "W1 only", "W1 then W2", "sideways asks/request", "requests reaching seat"], rows)
    h2("A5. Does the pull-up seat choice (#935) matter? seat share of the pull-ups each seat takes, k = 2 homing")
    rows = []
    for s in SEATS:
        # top-2 of S by hash: each seat is first choice for 1/S of nodes; with fallback the load stays 1/S
        mean = 1 / s
        rows.append([s, pct(mean), "+1 ask when first home down" if s > 1 else "no fallback"])
    table(["seats", "share per seat", "effect on bound"], rows)
    print("If every seat holds every federation row (seat-to-seat replication), the choice changes who carries the "
          "pull-up, not whether it finds the row, and adds at most one ask (ordered fallback). The Ceiling section shows "
          "when seats cannot stay full replicas; then the seat choice matters and W1 must carry the miss.")


# --------------------------------------------------------------------------
# B. Revocation freshness under withholding
# --------------------------------------------------------------------------
P_SPREAD = 0.5   # [assumption] chance per round an honest peer has picked up the newest snapshot
SEAT_LAG_ROUNDS = 1   # [assumption] seat-to-seat brings the newest to every seat within one round
SEAT_REACH = 0.99     # [assumption]


def rev_rounds(f: float, mode: str, horizon: int = 200) -> tuple[float, float]:
    """(mean rounds to hold the newest, P(still stale after 10 rounds)). Round 1 is the first ask."""
    stale = 1.0
    mean = 0.0
    p10 = None
    for n in range(1, horizon + 1):
        g = 1 - (1 - P_SPREAD) ** n
        if mode == "rotate1":
            p = (1 - f) * g
        elif mode == "rotate2":
            p = 1 - (1 - (1 - f) * g) ** 2
        elif mode == "seat2":
            seat = SEAT_REACH if n >= SEAT_LAG_ROUNDS else 0.0
            p = 1 - (1 - (1 - f) * g) * (1 - seat)
        else:
            raise ValueError(mode)
        mean += stale
        stale *= 1 - p
        if n == 10:
            p10 = stale
    return mean, p10


def rev_sticky(f: float) -> tuple[float, float]:
    """One fixed source: honest with 1-f (then like rotate with f=0), withholding with f (never)."""
    m0, s0 = rev_rounds(0.0, "rotate1")
    if f > 0:
        return math.inf, f + (1 - f) * s0
    return m0, s0


def section_b() -> None:
    h1("B. Revocation freshness under withholding")
    print(f"one round = {ROUND_S:.0f} s; honest peer has the newest by round n with 1-(1-{P_SPREAD})^n; "
          f"seat has it from round {SEAT_LAG_ROUNDS}, reachable {pct(SEAT_REACH)}")
    rows = []
    for f in (0.0, 0.1, 0.3, 0.5):
        ms, ss = rev_sticky(f)
        m1, s1 = rev_rounds(f, "rotate1")
        m2, s2 = rev_rounds(f, "rotate2")
        m3, s3 = rev_rounds(f, "seat2")
        rows.append([pct(f, 0), "never" if ms == math.inf else f"{ms:.2f}", pct(ss, 2), f"{m1:.2f}", pct(s1, 3),
                     f"{m2:.2f}", pct(s2, 4), f"{m3:.2f}", pct(s3, 6)])
    table(["f", "1 sticky rnds", "stale@10", "1 rotating", "stale@10", "2 peers", "stale@10", "peer+seat", "stale@10"], rows)
    h2("B2. Sybil peers: effective withholding share among referred peers")
    e_nodes = 1_000 * eligible_fraction()
    rows = []
    for sig in (0.01, 0.05, 0.2):
        # free-slot ranking: Sybils report SERVE_SLOTS free; honest nodes report fewer on average
        honest_top = (1 - slot_util(eligible_fraction())) ** SERVE_SLOTS  # P(honest node reports all free)
        sy = sig
        hn = (1 - sig) * honest_top
        ranked = sy / (sy + hn) if sy + hn > 0 else 0
        m_rr, s_rr = rev_rounds(sig, "rotate1")
        m_rk, s_rk = rev_rounds(min(ranked, 0.999), "rotate1")
        m_st, s_st = rev_rounds(min(ranked, 0.999), "seat2")
        rows.append([pct(sig, 0), pct(sig, 0), pct(ranked), f"{m_rr:.2f}", f"{m_rk:.2f}", f"{m_st:.2f}"])
    table(["Sybil share", "f_eff round-robin", "f_eff free-slot rank", "rounds rr", "rounds rank", "rounds rank+seat"], rows)
    h2("B3. Seat load of the two-source rule: every node asks a seat for signer heads once per check interval")
    rows = []
    for t_check in (300, 3_600, 86_400):
        r = [f"{t_check} s"]
        for n in NS:
            rate = n / t_check
            r.append(f"{rate:,.1f}/s = {rate * C_HEAD_S:.2f} core")
        rows.append(r)
    table(["check every"] + [fmt_n(n) for n in NS], rows)
    print("divide by the seat count; a node with a standing seat link pays no link setup (~0.3 ms per head instead of 1.5).")


# --------------------------------------------------------------------------
# C. First boot with zero peers (analytic; section S simulates it)
# --------------------------------------------------------------------------
def first_boot(p_ok: float, p_full_given_bad: float, seat_asks: int = 3, depth: int = 2) -> tuple[float, float, float]:
    """(P(no useful peer), mean time s, mean dials). Three referrals dialled in parallel; a full peer refuses
    with its own three referrals (CC 5.4.3), followed to `depth`; a dead peer costs the handshake timeout."""
    def level(d: int) -> tuple[float, float, float]:
        # returns P(fail), E[time | success-or-fail], E[dials]
        pf_entry = 1 - p_ok
        p_all_bad = pf_entry ** 3
        if d == 0:
            t = DIAL_S if p_all_bad < 1 else HANDSHAKE_TIMEOUT_S
            t = (1 - p_all_bad) * DIAL_S + p_all_bad * HANDSHAKE_TIMEOUT_S
            return p_all_bad, t, 3.0
        # some entry full: follow its referrals
        p_any_full = 1 - (1 - (1 - p_ok) * p_full_given_bad) ** 3
        sub_f, sub_t, sub_d = level(d - 1)
        fail = p_all_bad * (1 - p_any_full + p_any_full * sub_f)
        t = (1 - p_all_bad) * DIAL_S + p_all_bad * (p_any_full * (DIAL_S + sub_t) + (1 - p_any_full) * HANDSHAKE_TIMEOUT_S)
        dl = 3.0 + p_all_bad * p_any_full * sub_d
        return fail, t, dl
    f1, t1, d1 = level(depth)
    fail = 1.0
    t = 0.0
    dials = 0.0
    alive = 1.0
    for _ in range(seat_asks):
        t += alive * (DIAL_S + t1)
        dials += alive * (1 + d1)
        fail *= f1
        alive = fail
    return fail, t, dials


def section_c(sim: dict) -> None:
    h1("C. First boot with zero peers")
    print("simulated rows are in S2 (boot fail, boot s, p99 s, dials). Analytic check below, entry full share taken "
          "from the simulation of the same mix, dead share swept:")
    rows = []
    for fh, pon, r in sim["mixes"]:
        for dead in (r["dead"], 0.10, 0.30):
            full = min(0.99, r["full"])
            p_ok = (1 - dead) * (1 - full)
            p_full_bad = (1 - dead) * full / max(1e-12, 1 - p_ok)
            fail, t, dials = first_boot(p_ok, p_full_bad)
            rows.append([pct(fh, 0), pct(pon, 0), pct(dead, 1), pct(full, 1), pct(p_ok), f"{t:.1f}", f"{dials:.1f}", sci(fail)])
    table(["homes", "phone elig", "dead", "full", "P(entry ok)", "mean s", "dials", "P(fail)"], rows)


# --------------------------------------------------------------------------
# D. A seat that refers 100% of the time
# --------------------------------------------------------------------------
def session_cost_per_device(n: int) -> float:
    """Core-seconds per second one attributed device session costs the seat today (replicate.rs)."""
    idle = (READV_SLICE / READV_MAX_S) * C_MAYRECV_S
    fresh_rows_s = n * ROW_WRITES_DAY / 86_400
    fanout = fresh_rows_s * C_MAYRECV_S
    return idle + fanout


def section_d(sim: dict) -> None:
    h1("D. A seat that refers 100% of the time")
    r_core = 1 / C_REFERRAL_S
    print(f"referral answer: {C_REFERRAL_S * 1e3:.1f} ms -> {r_core:.0f}/s per core; {REFERRAL_BYTES:,} B -> "
          f"NIC bound {NIC_BYTES_S / REFERRAL_BYTES:,.0f}/s per seat")
    h2("D1. Seat CPU per device: full replication session today vs referral-only")
    ref_rate = (sim["seat_only"]["seat_refs_node_day"] + BOOTS_PER_NODE_DAY * DIALS_PER_BOOT_SEAT) / 86_400
    print(f"referral demand per node: {ref_rate * 86_400:.2f}/day (seat-only refers re-homes, plus first boots); with peers "
          f"referring re-homes it is {(sim['seat_refs_node_day'] + BOOTS_PER_NODE_DAY * DIALS_PER_BOOT_SEAT):.3f}/day")
    rows = []
    for n in NS:
        sess = session_cost_per_device(n)
        ref = ref_rate * C_REFERRAL_S
        rows.append([fmt_n(n), f"{sess * 1e6:,.1f} us/s", f"{n * sess:,.1f}", f"{ref * 1e6:.3f} us/s", f"{n * ref:.3f}",
                     f"{sess / ref:,.0f}x"])
    table(["N", "session/device", "cores (all on 1 seat)", "referral/device", "cores", "ratio"], rows)
    print("session cost = readvertise slice (4,096 ids per 600 s) + one MayReceive per fresh row per device: the second term "
          "grows with N, so all sessions together grow with N^2.")
    h2("D2. Proxy load under 100% referral (from section S, N = 10k; ratios carry to any N at the same mix)")
    table(["order", "clients mean", "p99", "max", "of serve slots", "refused dials/day/node"],
          [[o, f"{sim[o]['mean']:.2f}", sim[o]["p99"], sim[o]["max"], SERVE_SLOTS, f"{sim[o]['refused']:.2f}"]
           for o in ("round-robin", "free-slot rank")])
    req = FETCH_PER_H / 3600
    rows = []
    for c in (sim["round-robin"]["mean"], sim["round-robin"]["p99"], SERVE_SLOTS):
        load = (c + 1) * req
        bytes_s = load * ROW_BYTES
        rows.append([f"{c:.2f}", f"{load * 3600:.0f}/h", f"{bytes_s:.0f} B/s", pct(bytes_s / (2_800 * RHO * c) if c else 0)])
    table(["clients", "row asks at proxy", "row bytes", "of home-class real budget on those links"], rows)
    h2("D3. Requests reaching a row with no seat body service (section A4 bound, W1 only)")
    for n in NS:
        loc, _, _ = walk_random(n, 0, 0.02)
        f1, _ = walk_directed(3, 3)
        print(f"  N {fmt_n(n):>5}: {pct(loc + (1 - loc) * f1, 4)} (k = 3 custodians)")


# --------------------------------------------------------------------------
# E. Durability with zero seat custody
# --------------------------------------------------------------------------
MU_HOME_Y = 0.5    # [assumption] permanent loss (reset, retirement) per home holder per year
MU_PHONE_Y = 1.0   # [assumption]


def mttdl_years(k: int, mu_y: float, repair_d: float) -> float:
    """Mean time to lose all k holders, one repair at a time at rate 1/repair_d (CTMC, absorbing at 0)."""
    mu = mu_y / 365.0
    rr = 1 / repair_d
    # states 1..k ; T_j = expected time to absorption from j
    # T_j (j mu + r_j) = 1 + j mu T_{j-1} + r_j T_{j+1}, r_k = 0, T_0 = 0
    size = k
    a = [[0.0] * size for _ in range(size)]
    b = [1.0] * size
    for j in range(1, k + 1):
        i = j - 1
        rj = rr if j < k else 0.0
        a[i][i] = j * mu + rj
        if j - 1 >= 1:
            a[i][i - 1] = -j * mu
        if j < k:
            a[i][i + 1] = -rj
    # gaussian elimination
    for c in range(size):
        p = max(range(c, size), key=lambda r: abs(a[r][c]))
        a[c], a[p] = a[p], a[c]
        b[c], b[p] = b[p], b[c]
        for r in range(size):
            if r != c and a[r][c] != 0:
                fct = a[r][c] / a[c][c]
                for cc in range(c, size):
                    a[r][cc] -= fct * a[c][cc]
                b[r] -= fct * b[c]
    return b[k - 1] / a[k - 1][k - 1] / 365.0


def section_e() -> None:
    h1("E. Durability with zero seat custody")
    print(f"permanent loss per holder: home {MU_HOME_Y}/yr, phone {MU_PHONE_Y}/yr; repair re-recruits one holder in "
          "T_rep after holding claims fall below target (CC 6.1.5.1); independent failures")
    rows = []
    for k in (1, 2, 3, 4, 5, 6):
        r = [k]
        for mu, rep in ((MU_HOME_Y, 1), (MU_HOME_Y, 7), (MU_PHONE_Y, 1)):
            m = mttdl_years(k, mu, rep)
            r.append(sci(1 - math.exp(-1 / m)))
        r.append(sci((1 - home_up()) ** k))
        r.append(sci((1 - phone_elig()) ** k))
        rows.append(r)
    table(["k", "loss/yr home T1d", "home T7d", "phone T1d", "unreachable home", "unreachable phone"], rows)
    h2("E2. Expected federation rows lost per year across the whole store (N x 12 rows), homes, T_rep 1 d")
    rows = []
    for k in (2, 3, 4):
        p = 1 - math.exp(-1 / mttdl_years(k, MU_HOME_Y, 1))
        rows.append([k] + [sci(p * n * ROWS_PER_NODE) for n in NS])
    table(["k"] + [fmt_n(n) for n in NS], rows)
    print("correlated loss (one owner's homes, one ISP, one region) is not modelled; spread custodians across owners.")


# --------------------------------------------------------------------------
# F. Referral freshness against churn (analytic; section S checks it)
# --------------------------------------------------------------------------
def dead_on_arrival(t_report: float, hold_s: float = 30.0) -> float:
    """Share of referred entries no longer eligible when dialled: age ~ U(0, T) + hold."""
    a = t_report / 2 + hold_s
    ph = (1 - FRAC_HOME)
    p_on = phone_elig() * ph / (phone_elig() * ph + FRAC_HOME * home_up())
    lose_phone = 1 - math.exp(-a / (PHONE_ON_H * 3600))
    lose_home = 1 - math.exp(-a / (HOME_MTBF_H * 3600))
    return p_on * lose_phone + (1 - p_on) * lose_home


def section_f(sim: dict) -> None:
    h1("F. Referral freshness against churn")
    full = sim["round-robin"]["full"]
    rows = []
    for t in (60, 600, 1_800, 3_600, 4 * 3_600):
        d = dead_on_arrival(t)
        fl = full * t / T_REPORT_S   # [inference] fills since the report grow with its age
        bad = 1 - (1 - d) * (1 - fl)
        rows.append([f"{t} s", pct(d, 2), pct(fl, 2), pct(bad, 2), sci(bad ** 3)])
    table(["report age bound", "dead on arrival", "full on arrival", "entry bad", "all 3 bad"], rows)
    print(f"simulated at T_report {T_REPORT_S:.0f} s (round-robin): dead {pct(sim['round-robin']['dead'], 2)}, "
          f"full {pct(sim['round-robin']['full'], 2)}; free-slot rank: dead {pct(sim['free-slot rank']['dead'], 2)}, "
          f"full {pct(sim['free-slot rank']['full'], 2)}")


# --------------------------------------------------------------------------
# S. Discrete-event simulation (N = 10k, 48 h)
# --------------------------------------------------------------------------
def simulate(order: str, n: int = 10_000, hours: float = 48.0, warm_h: float = 6.0, t_report: float = T_REPORT_S,
             proxy_refers: bool = True, seed: int = SEED, frac_home: float = FRAC_HOME,
             phone_on: float | None = None) -> dict:
    rng = random.Random(seed)
    p_on = phone_elig() if phone_on is None else phone_on
    ph_on_h, ph_off_h = 24 * p_on, 24 * (1 - p_on)
    horizon = hours * 3600
    warm = warm_h * 3600
    is_home = [rng.random() < frac_home for _ in range(n)]
    anon = [rng.random() < ANON for _ in range(n)]
    on = [False] * n                    # eligible (relay offered) now
    hist_t: list[list[float]] = [[] for _ in range(n)]     # change times of (eligible, clients)
    hist_v: list[list[tuple[bool, int]]] = [[] for _ in range(n)]
    clients: list[set] = [set() for _ in range(n)]
    proxies: list[list[int]] = [[] for _ in range(n)]
    phase = [rng.random() * t_report for _ in range(n)]
    ev: list = []

    def record(i: int, t: float) -> None:
        hist_t[i].append(t)
        hist_v[i].append((on[i], len(clients[i])))

    for i in range(n):
        if is_home[i]:
            on[i] = rng.random() < home_up()
            mean = HOME_MTBF_H if on[i] else HOME_MTTR_H
        else:
            on[i] = rng.random() < p_on
            mean = ph_on_h if on[i] else ph_off_h
        if anon[i]:
            on[i] = False
        heapq.heappush(ev, (rng.expovariate(1 / (mean * 3600)), 0, i))
        record(i, -1.0)

    def view(i: int, t: float) -> tuple[bool, int]:
        tr = t - ((t - phase[i]) % t_report)
        j = bisect.bisect_right(hist_t[i], tr) - 1
        return hist_v[i][max(j, 0)]

    rr_ptr = [0]
    stats = dict(seat_refs=0, proxy_refs=0, tries=0, dead=0, full=0, refused=0, unhomed=0, rehomes=0)

    def candidates(t: float, start: int | None = None) -> list[int]:
        out = []
        if order == "round-robin":
            p = rr_ptr[0] if start is None else start
            steps = 0
            while len(out) < MAX_REFERRALS and steps < n:
                p = (p + 1) % n
                steps += 1
                el, c = view(p, t)
                if el and c < SERVE_SLOTS:
                    out.append(p)
            if start is None:
                rr_ptr[0] = p
        else:
            pool = []
            tries = 0
            while len(pool) < 30 and tries < 400:
                tries += 1
                p = rng.randrange(n)
                el, c = view(p, t)
                if el and c < SERVE_SLOTS:
                    pool.append((-(SERVE_SLOTS - c), rng.random(), p))
            pool.sort()
            out = [p for _, _, p in pool[:MAX_REFERRALS]]
        return out

    measuring = [False]

    def try_list(i: int, cand: list[int], t: float) -> bool:
        for p in cand:
            if p == i or p in proxies[i]:
                continue
            if measuring[0]:
                stats["tries"] += 1
            if not on[p]:
                if measuring[0]:
                    stats["dead"] += 1
                continue
            if len(clients[p]) >= SERVE_SLOTS:
                if measuring[0]:
                    stats["full"] += 1
                    stats["refused"] += 1
                continue
            clients[p].add(i)
            proxies[i].append(p)
            record(p, t)
            return True
        return False

    def home(i: int, t: float) -> None:
        for _attempt in range(6):
            if len(proxies[i]) >= K_HOME:
                return
            ok = False
            if proxy_refers and proxies[i]:
                if measuring[0]:
                    stats["proxy_refs"] += 1
                ok = try_list(i, candidates(t, start=rng.randrange(n)), t)
            if not ok:
                if measuring[0]:
                    stats["seat_refs"] += 1
                ok = try_list(i, candidates(t), t)
        if len(proxies[i]) < K_HOME and measuring[0]:
            stats["unhomed"] += 1

    for i in range(n):
        home(i, 0.0)

    samples: list[int] = []
    short: list[float] = []
    next_sample = warm
    boots: list[tuple[float, int, bool]] = []
    boot_every = 120.0
    next_boot = warm
    while ev:
        t, kind, i = heapq.heappop(ev)
        if t > horizon:
            break
        measuring[0] = t >= warm
        while next_sample <= t:
            samples.extend(len(clients[p]) for p in range(n) if on[p])
            short.append(sum(K_HOME - len(proxies[c]) for c in range(n)) / (K_HOME * n))
            next_sample += 3600
        while next_boot <= t:
            boots.append(first_boot_sim(next_boot, candidates, on, clients, rng))
            next_boot += boot_every
        if is_home[i]:
            nxt = not on[i] if not anon[i] else False
            mean = HOME_MTBF_H if nxt else HOME_MTTR_H
        else:
            nxt = (not on[i]) if not anon[i] else False
            mean = ph_on_h if nxt else ph_off_h
        if anon[i]:
            # anon nodes toggle presence only; never relay
            heapq.heappush(ev, (t + rng.expovariate(1 / (mean * 3600)), 0, i))
            continue
        on[i] = nxt
        if not on[i]:
            lost = list(clients[i])
            clients[i].clear()
            for c in lost:
                proxies[c].remove(i)
            record(i, t)
            for c in lost:
                if measuring[0]:
                    stats["rehomes"] += 1
                home(c, t)
        else:
            record(i, t)
        heapq.heappush(ev, (t + rng.expovariate(1 / (mean * 3600)), 0, i))

    days = (horizon - warm) / 86_400
    samples.sort()
    tries = max(1, stats["tries"])
    ok_boots = [b for b in boots if b[2]]
    return {
        "mean": sum(samples) / len(samples),
        "p99": samples[int(0.99 * (len(samples) - 1))],
        "max": samples[-1],
        "dead": stats["dead"] / tries,
        "full": stats["full"] / tries,
        "refused": stats["refused"] / n / days,
        "seat_refs_node_day": stats["seat_refs"] / n / days,
        "proxy_refs_node_day": stats["proxy_refs"] / n / days,
        "rehomes_node_day": stats["rehomes"] / n / days,
        "unhomed": stats["unhomed"],
        "short": sum(short) / len(short),
        "e": sum(on) / n,
        "boot_fail": 1 - len(ok_boots) / len(boots),
        "boot_mean_s": sum(b[0] for b in ok_boots) / max(1, len(ok_boots)),
        "boot_p99_s": sorted(b[0] for b in ok_boots)[int(0.99 * (len(ok_boots) - 1))] if ok_boots else math.inf,
        "boot_dials": sum(b[1] for b in boots) / len(boots),
        "boots": len(boots),
    }


def first_boot_sim(t0, candidates, on, clients, rng) -> tuple[float, int, bool]:
    """A stranger: up to 3 seat asks; each returns 3 entries dialled in parallel; a full entry refers
    onward (depth 2). Returns (seconds to first useful peer, dials, success). Does not take the slot."""
    t = 0.0
    dials = 0
    for _ask in range(3):
        t += DIAL_S
        dials += 1
        frontier = candidates(t0 + t)
        for _depth in range(3):
            if not frontier:
                break
            dials += len(frontier)
            good = [p for p in frontier if on[p] and len(clients[p]) < SERVE_SLOTS]
            if good:
                return t + DIAL_S, dials, True
            full = [p for p in frontier if on[p]]
            if full:
                t += DIAL_S
                frontier = candidates(t0 + t, start=rng.randrange(len(on)))
            else:
                t += HANDSHAKE_TIMEOUT_S
                break
    return t, dials, False


MIXES = [(0.30, 1 / 3), (0.10, 1 / 3), (0.05, 0.2), (0.0, 0.2), (0.0, 0.1)]   # (home share, phone eligible share)


def section_s() -> dict:
    h1("S. Discrete-event simulation: N = 10,000, 48 h (6 h warm-up), T_report 600 s")
    out = {}
    for order in ("round-robin", "free-slot rank"):
        out[order] = simulate(order)
    alt = simulate("round-robin", proxy_refers=False, seed=SEED + 1)
    rows = []
    for name, r in (("round-robin", out["round-robin"]), ("free-slot rank", out["free-slot rank"]),
                    ("rr, seat-only refers", alt)):
        rows.append([name, f"{r['mean']:.2f}", r["p99"], r["max"], pct(r["dead"], 2), pct(r["full"], 2),
                     f"{r['rehomes_node_day']:.2f}", f"{r['seat_refs_node_day']:.3f}", f"{r['proxy_refs_node_day']:.2f}",
                     r["unhomed"], pct(r["boot_fail"], 2), f"{r['boot_mean_s']:.1f}", f"{r['boot_p99_s']:.0f}",
                     f"{r['boot_dials']:.1f}"])
    table(["order", "cl mean", "p99", "max", "dead", "full", "rehome/n/d", "seat ref/n/d", "peer ref/n/d", "unhomed",
           "boot fail", "boot s", "p99 s", "dials"], rows)
    out["seat_refs_node_day"] = out["round-robin"]["seat_refs_node_day"]
    out["seat_only"] = alt
    h2("S2. Round-robin, peers refer, across population mixes")
    out["mixes"] = []
    rows = []
    for fh, pon in MIXES:
        r = simulate("round-robin", frac_home=fh, phone_on=pon, seed=SEED + 2)
        out["mixes"].append((fh, pon, r))
        e = eligible_fraction(fh, pon)
        rows.append([pct(fh, 0), pct(pon, 0), f"{e:.3f}", f"{slot_util(e):.2f}", f"{r['mean']:.2f}", pct(r["dead"], 2),
                     pct(r["full"], 2), pct(r["short"], 2), f"{r['seat_refs_node_day']:.3f}", pct(r["boot_fail"], 2),
                     f"{r['boot_mean_s']:.1f}", f"{r['boot_p99_s']:.0f}", f"{r['boot_dials']:.1f}"])
    table(["homes", "phone elig", "e", "util", "cl mean", "dead", "full", "links unmet", "seat ref/n/d", "boot fail",
           "boot s", "p99 s", "dials"], rows)
    print("links unmet = share of the 2N wanted homing links not held at an hourly sample; boot = a stranger with only "
          "the seats' routes (up to 3 seat asks, referral depth 2 through full peers).")
    return out


# --------------------------------------------------------------------------
# Ceiling
# --------------------------------------------------------------------------
BOOTS_PER_NODE_DAY = 1 / 90     # [assumption] reinstalls + new nodes
LAUNCH_BURST = 0.10             # [assumption] share of N that first-boots in one launch hour
DIALS_PER_BOOT_SEAT = 1.2       # seat asks per first boot (section S)
T_CHECK_S = 3_600               # [assumption] revocation head check


def section_ceiling(sim: dict) -> None:
    h1("Ceiling: largest N in referral-only mode, by binding term")
    cap = SEAT_CORES / C_REFERRAL_S
    cap = min(cap, NIC_BYTES_S / REFERRAL_BYTES)
    print(f"one seat answers {cap:,.0f} referrals/s ({SEAT_CORES} cores, {C_REFERRAL_S * 1e3:.0f} ms, NIC "
          f"{NIC_BYTES_S / REFERRAL_BYTES:,.0f}/s)")
    peers_refer = (sim["seat_refs_node_day"] + BOOTS_PER_NODE_DAY * DIALS_PER_BOOT_SEAT) / 86_400
    steady = (sim["seat_only"]["seat_refs_node_day"] + BOOTS_PER_NODE_DAY * DIALS_PER_BOOT_SEAT) / 86_400
    rev = 1 / T_CHECK_S
    burst = LAUNCH_BURST * DIALS_PER_BOOT_SEAT / 3600
    rev_cap = SEAT_CORES / C_HEAD_S
    s2s_rows_day_per_link = RATE_SEAT * RHO * 86_400 / ROW_BYTES
    nic_ingest = NIC_BYTES_S * 86_400 / (ROW_WRITES_DAY * ROW_BYTES)
    rows = []
    for s in SEATS:
        n_ref = s * cap / peers_refer
        n_ref_so = s * cap / steady
        n_rev = s * rev_cap / rev
        n_burst = s * cap / burst
        n_s2s = min(nic_ingest, (s - 1) * s2s_rows_day_per_link / ROW_WRITES_DAY) if s > 1 else nic_ingest
        rows.append([s, fmt_n(n_ref), fmt_n(n_ref_so), fmt_n(n_burst), fmt_n(n_rev), fmt_n(n_s2s)])
    table(["seats", "referrals (peers refer)", "referrals (seat-only)", f"launch burst {pct(LAUNCH_BURST, 0)}/h",
           f"2-source rev @{T_CHECK_S}s", "seat-to-seat ingest"], rows)
    print("seat-to-seat ingest applies only if seats stay full replicas: every row written anywhere crosses the seat class "
          f"({RATE_SEAT:,} B/s x rho {RHO}) into each seat over its S-1 seat links; one seat is bounded by its NIC.")
    h2("N-free bound: eligible-peer slot supply, demand 2 links per node over 6 serve slots per eligible node")
    rows = []
    for fh in (0.30, 0.20, 0.10, 0.05, 0.0):
        for pon in (1 / 3, 0.2, 0.1):
            e = eligible_fraction(fh, pon)
            u = slot_util(e)
            rows.append([pct(fh, 0), pct(pon, 0), f"{e:.3f}", f"{u:.2f}", pct(max(0.0, 1 - 1 / u))])
    table(["homes", "phone eligible", "e", "util", "links unmet (floor)"], rows)
    print(f"break-even: e >= {K_HOME / SERVE_SLOTS:.3f}; this holds at every N and no seat count changes it.")


# --------------------------------------------------------------------------
# G. W1 under owner budgets, and rows with no author to ask
# --------------------------------------------------------------------------
K_CUSTODY = 4   # section E target


def walk_ranked(b: float, fan: int, k: int = K_CUSTODY, author: bool = True,
                view_dead: float = 0.002) -> tuple[float, float]:
    """Placement walked the ranking H(row||peer) over nodes that offered and put the row on the first k that
    accepted (a node over its owner's budget refuses, CC 6.1.5 B3). The finder walks the same ranking, up to
    `fan` ranked nodes after the optional author ask. Returns (find, mean asks per miss), exact by DP."""
    a = A_CUSTODIAN * (1 - view_dead)
    miss = 1.0
    asks = 0.0
    if author:
        asks += 1
        miss *= 1 - A_AUTHOR
    # dist[j] = P(still missing, j custodians passed so far)
    dist = {0: miss}
    for _ in range(fan):
        nxt: dict[int, float] = {}
        for j, pr in dist.items():
            if j >= k:          # every custodian already passed: the rest of the ranking holds nothing
                nxt[j] = nxt.get(j, 0.0) + pr
                continue
            asks += pr
            nxt[j] = nxt.get(j, 0.0) + pr * b                  # over budget at placement: never held it
            nxt[j + 1] = nxt.get(j + 1, 0.0) + pr * (1 - b) * (1 - a)   # custodian, unreachable now
        dist = nxt
    return 1 - sum(dist.values()), asks


def poisson_tail(lam: float, b: int) -> float:
    """P(X >= b), X ~ Poisson(lam), normal approximation with continuity correction."""
    z = (b - 0.5 - lam) / math.sqrt(lam)
    return 0.5 * math.erfc(z / math.sqrt(2))


def section_g() -> None:
    h1("G. W1 under owner budgets; rows with no author (anonymous publication key)")
    hosts = (1 - ANON) * FRAC_HOME * 0.6 + (1 - ANON) * (1 - FRAC_HOME) * phone_elig() * 0.0
    lam = K_CUSTODY * ROWS_PER_NODE / ((1 - ANON) * FRAC_HOME)
    print(f"owner budget [assumption]: B custody rows per owner per cohort_scope; mean custody load per home/server "
          f"= k x rows/node / home share = {lam:.0f} rows ({lam * ROW_BYTES / 1e6:.2f} MB) at k = {K_CUSTODY}, any N.")
    print("refusal share b under HRW spreading (Poisson load, one node per owner): "
          + ", ".join(f"B = {m:.2f}x mean -> {pct(poisson_tail(lam, int(m * lam)), 2)}" for m in (0.9, 1.0, 1.2, 1.5)))
    print("b of 10-30% therefore means budgets below the mean load, or owners whose budget covers several nodes; swept:")
    rows = []
    for b in (0.0, 0.1, 0.2, 0.3):
        r = [pct(b, 0)]
        for author in (True, False):
            for fan in (3, 5, 8):
                f, a = walk_ranked(b, fan, author=author)
                r.append(f"{pct(f, 4)} / {a:.2f}")
        rows.append(r)
    table(["refused b", "author F=3", "author F=5", "author F=8", "anon F=3", "anon F=5", "anon F=8"], rows)
    print("cell = find rate / mean asks per miss; F = ranked nodes asked after the author ask; k = 4 custodians.")
    h2("G2. Smallest fan-out F reaching 99.999% of misses, k = 4")
    rows = []
    for b in (0.0, 0.1, 0.2, 0.3):
        r = [pct(b, 0)]
        for author in (True, False):
            fan = next((f for f in range(1, 30) if walk_ranked(b, f, author=author)[0] >= 0.99999), None)
            f, a = walk_ranked(b, fan, author=author)
            r.append(f"F={fan}: {pct(f, 4)}, {a:.2f} asks")
        rows.append(r)
    table(["refused b", "with author", "anonymous (no author)"], rows)


# --------------------------------------------------------------------------
# H. Sybils against a peer-measured record
# --------------------------------------------------------------------------
def section_h() -> None:
    h1("H. Sybils against a record measured by the peers served")
    print("Sybils vouch for each other: each Sybil's record = sigma x N_e - 1 vouches, above any honest record "
          "(honest ~ distinct peers served per window, ~8/day here) once sigma x N_e > ~20; true at every N >= 10k.")
    print("R1 = the record SELECTS the 3 named (global ranking); R2 = round-robin selects 3, the record only ORDERS "
          "them (the asker dials in that order); B-cap = R1 with no node above c = 2x its fair share of referrals; "
          "B-first = R2 counting only records the asker observed itself (its own served links).")
    rows = []
    for sig in (0.01, 0.05, 0.2):
        r1 = 1.0
        r2 = 1 - (1 - sig) ** 3
        cap = min(1.0, 2 * sig)
        first = sig
        cells = [pct(sig, 0)]
        for fe in (r1, r2, cap, first):
            m, _ = rev_rounds(min(fe, 0.999), "rotate1")
            ms, _ = rev_rounds(min(fe, 0.999), "seat2")
            cells.append(f"{pct(fe)} ({m:.1f}/{ms:.2f})")
        rows.append(cells)
    table(["Sybil share", "R1 select", "R2 order only", "B-cap 2x", "B-first-hand"], rows)
    print("cell = share of first-dialled referred peers that are Sybil (revocation rounds: one rotating source / "
          "peer + seat). Under R1 the referred list is all Sybil at any sigma; strangers' first peers are all Sybil.")


# --------------------------------------------------------------------------
# I. The revocation check interval
# --------------------------------------------------------------------------
HEAD_BYTES = 4_096   # [assumption] one signed snapshot head (hybrid signature) plus framing


def section_i() -> None:
    h1("I. Revocation check interval, two sources (one a seat where reachable), per 1M nodes")
    rows = []
    for t in (300, 900, 3_600, 21_600):
        rate = 1e6 / t
        p_seat = 1 - (1 - 0.7) * (1 - SEAT_REACH)            # f = 30% on the peer source
        p_peers = 1 - 0.3 ** 2                                # two rotating peers, f = 30%
        st_seat = t / 2 + t * (1 / p_seat - 1) + ROUND_S
        st_peer = t / 2 + t * (1 / p_peers - 1) + ROUND_S
        rows.append([f"{t // 60} min", f"{rate:,.0f}/s", f"{rate * C_HEAD_S:.2f}", f"{rate * 0.3e-3:.2f}",
                     f"{rate * HEAD_BYTES / 1e6:.1f} MB/s", f"{st_seat / 60:.1f} min", f"{(0.99 * t + ROUND_S) / 60:.0f} min",
                     f"{st_peer / 60:.1f} min"])
    table(["interval", "seat asks", "cores (new link)", "cores (standing link)", "bytes", "mean exposure",
           "p99 exposure", "peers only, f=30%"], rows)
    print("exposure = time a revoked key is still accepted by an asker after the snapshot is out; spread over all seats.")


# --------------------------------------------------------------------------
# J. Phone custody under the uniform rule (live, possession-weighted claims)
# --------------------------------------------------------------------------
TX_H = 0.5   # [assumption] re-placement after a claim lapses: rank walk + one row transfer
PHONE_OFFER_SHARE = ((1 - FRAC_HOME) * phone_elig()) / ((1 - FRAC_HOME) * phone_elig() + FRAC_HOME * home_up())


def slot_timeline(ttl_h: float) -> dict:
    """One custody slot as a renewal process (closed form). A claim counts while renewed within ttl_h; a phone
    renews only while it offers (charging, unmetered) [assumption]; an absent node's claim keeps counting until
    ttl_h, then reads as unknown and the slot re-places after TX_H onto the next node in rank."""
    acc = dict(good=0.0, dilute=0.0, hole=0.0, phone_good=0.0, cycle=0.0)
    for phone, w in ((True, PHONE_OFFER_SHARE), (False, 1 - PHONE_OFFER_SHARE)):
        on_m, off_m = (PHONE_ON_H, PHONE_OFF_H) if phone else (HOME_MTBF_H, HOME_MTTR_H)
        p_lapse = math.exp(-ttl_h / off_m)                 # an absence outlasts the TTL
        n_on = 1 / p_lapse                                 # on-spells per placement
        short_off = off_m - ttl_h * p_lapse / (1 - p_lapse)    # E[off | off < ttl]
        good = on_m * n_on
        dilute = (n_on - 1) * short_off + ttl_h
        acc["good"] += w * good
        acc["dilute"] += w * dilute
        acc["hole"] += w * TX_H
        acc["phone_good"] += w * good if phone else 0.0
        acc["cycle"] += w * (good + dilute + TX_H)
    tot = acc["cycle"]
    return dict(good=acc["good"] / tot, dilute=acc["dilute"] / tot, hole=acc["hole"] / tot,
                phone=acc["phone_good"] / acc["good"], per_day=24 / tot)


def section_j() -> None:
    h1("J. Phone custody under the uniform rule: live, possession-weighted claims; a lapsed claim reads unknown")
    print(f"phones are {pct(PHONE_OFFER_SHARE)} of nodes offering at a random instant, so HRW places that share of "
          f"custody on phones; re-placement {TX_H} h after a lapse; a phone off the charger does not renew [assumption]")
    rows = []
    for ttl in (0.25, 1.0, 6.0, 24.0):
        r = slot_timeline(ttl)
        bad = 1 - r["good"]
        rows.append([f"{ttl:g} h", pct(r["good"], 2), pct(r["dilute"], 2), pct(r["hole"], 2), pct(r["phone"], 1),
                     sci(bad ** K_CUSTODY), f"{K_CUSTODY * r['per_day']:.2f}"])
    homes_only = (1 - home_up()) ** K_CUSTODY
    table(["claim TTL", "counted+reachable", "counted, absent (dilutes k)", "lapsed, re-placing", "phone share of reachable",
           f"unreachable k={K_CUSTODY}", "re-placements/row/day"], rows)
    print(f"class rule (homes/servers only) for comparison: unreachable {sci(homes_only)}, "
          f"{K_CUSTODY * 24 / (HOME_MTBF_H + HOME_MTTR_H):.2f} re-placements/row/day (counting every outage)")
    r1 = slot_timeline(1.0)
    traffic = 1e6 * ROWS_PER_NODE * K_CUSTODY * r1["per_day"] * ROW_BYTES / 86_400
    print(f"re-placement traffic at 1M nodes, TTL 1 h: {traffic / 1e6:.2f} MB/s across the federation "
          f"({traffic / (1e6 * (1 - ANON) * FRAC_HOME):.1f} B/s per home/server).")
    print("home permanent loss is left out of the re-placement rate (it adds 0.5/yr per slot).")
    h2("J2. The cost moves to the walk: ranked offering phones that hold nothing act as refusals")
    b_eff = PHONE_OFFER_SHARE * (1 - r1["phone"])
    for author in (True, False):
        fan = next(f for f in range(1, 40) if walk_ranked(b_eff, f, author=author)[0] >= 0.99999)
        f3, a3 = walk_ranked(b_eff, 3, author=author)
        print(f"  {'with author' if author else 'anonymous  '}: b_eff {pct(b_eff)}; F=3 finds {pct(f3, 3)}; "
              f"F={fan} reaches 99.999% ({walk_ranked(b_eff, fan, author=author)[1]:.2f} asks/miss)")
    print("unless custody ranks over standing homes/servers only, or over nodes that offered custody for the period.")


# --------------------------------------------------------------------------
# K. A federation-scope mailbox on k custodians instead of a serve seat
# --------------------------------------------------------------------------
MB_ANON_SHARE = 0.10      # [assumption] receivers that use federation-scope anonymous delivery
MB_MSG_H = 2.0            # [assumption] envelopes per such receiver per hour
MB_ENVELOPE = 8_192       # [assumption] mean envelope (MAX_OPAQUE_PAYLOAD-sized) bytes
MB_HOLD_S = 7_200         # [edge src/mesh/mailbox.rs max_hold_ms default, MAX_SEALED_TTL_S]
MB_MAX_TOTAL = 16 * 2 ** 20   # [edge mailbox.rs max_held_total_bytes default]
MB_MAX_RECIPIENTS = 8_192     # [edge mailbox.rs max_recipients_tracked default]


def section_k() -> None:
    h1("K. Federation-scope mailbox on k custodians (ranked H(mailbox||node||period) over nodes that offered for the period)")
    view_dead = 0.001   # [assumption] sender and receiver standing views differ on the hour scale
    rows = []
    for k in (1, 2, 3, 5):
        r = [k]
        for f in (0.0, 0.1, 0.3):
            fails = []
            for gap_s in (60, 1_800, 3_600):
                a = home_up() * math.exp(-gap_s / 3600 / HOME_MTBF_H)   # up at deposit and still up at fetch
                p = (1 - f) * (1 - view_dead) * a
                fails.append(1 - (1 - p) ** k)
            r.append(f"{pct(fails[0], 3)} / {pct(fails[2], 3)}")
        rows.append(r)
    table(["k", "f=0 (1 min / 1 h gap)", "f=10%", "f=30%"], rows)
    print("cell = delivery success when the receiver fetches 1 min / 1 h after the deposit; the sender deposits to all k.")
    h2("K2. Latency and load at 1M nodes")
    hosts = 1e6 * (1 - ANON) * FRAC_HOME
    recv = 1e6 * MB_ANON_SHARE
    rows = []
    for poll in (60, 300, 900):
        for k in (3, 5):
            polls = recv * k / poll
            dep = recv * MB_MSG_H * k / 3600
            per_polls = polls / hosts
            held_recip = recv * k / hosts
            held_bytes = recv * MB_MSG_H * (MB_HOLD_S / 3600) * MB_ENVELOPE * k / hosts
            rows.append([f"{poll} s", k, f"{poll / 2 + DIAL_S:.0f} s", f"{polls:,.0f}/s", f"{per_polls:.3f}/s",
                         f"{dep / hosts * 3600:.1f}/h", f"{held_recip:.1f} (cap {MB_MAX_RECIPIENTS})",
                         f"{held_bytes / 1e3:.1f} KB (cap {MB_MAX_TOTAL // 2**20} MiB)"])
    table(["poll", "k", "mean latency", "polls, all", "polls per custodian", "deposits per custodian",
           "mailboxes held", "bytes held"], rows)
    print(f"the same polls on seats: {recv / 60:,.0f}/s at 60 s, spread over the seats; per-custodian load is ~1e-5 of that.")
    h2("K3. Capture: an attacker holding all k ranks of one mailbox")
    rows = []
    for share in (0.01, 0.05, 0.2):
        rows.append([pct(share, 0)] + [sci(share ** k) for k in (1, 3, 5)])
    table(["attacker share of standing homes", "k=1", "k=3", "k=5"], rows)
    print(f"if keys minted after the period salt can rank, the attacker grinds: ~{hosts / K_CUSTODY:,.0f} hash tries per "
          "rank won, cheap unless each try costs a standing node; the ranking must use only nodes whose standing predates "
          "the period's salt.")

# --------------------------------------------------------------------------
# L. CC's pinned rank and fetch order; grinding; false device_class
# --------------------------------------------------------------------------
# Pinned by CC (relayed 2026-12-13): rank = SHA-256("ciris-custody/v1/rank" || custody key || node kid), lowest
# first, at most one place per owner; eligible = owner-bound, live occurrence with a route, no opt-out, device
# class server/embedded/service, not a serve seat; fetch = 1 signer node, first 3 of the custody order, 1 seat.
CUSTODY_SHARE = 0.20        # [assumption] nodes of class server/embedded/service that are eligible
NODES_PER_OWNER = 2.5       # [assumption] honest
KEYGEN_S = 20e-6            # [assumption] one Ed25519 keygen + kid hash: the cost of one grinding try
SHA_S = 5e-8                # [assumption] one SHA-256 of the rank preimage (if the kid can be varied cheaply)
FETCH_CUSTODY = 3           # [CC pinned] first three of the custody order


def pinned_walk(b: float, att_first3: float = 0.0, signer: bool = True) -> tuple[float, float]:
    """Signer node, then the first 3 of the custody order, then one seat. Each of the 3 holds the row with 1-b
    (placement skipped refusers, so a refuser in the first 3 holds nothing); a withholding attacker in one of the
    first 3 (probability att_first3, at most one place per owner) answers Miss. Returns (P(found by a peer),
    mean peer asks)."""
    a = A_CUSTODIAN
    miss = 1.0
    asks = 0.0
    if signer:
        asks += 1
        miss *= 1 - A_AUTHOR
    honest_places = FETCH_CUSTODY - att_first3   # expected honest places among the first three
    # each honest place answers with (1-b) a; attacker places never answer
    p_one = (1 - b) * a
    # mixture over whether an attacker place is present
    m_with = (1 - p_one) ** (FETCH_CUSTODY - 1)
    m_without = (1 - p_one) ** FETCH_CUSTODY
    mm = att_first3 * m_with + (1 - att_first3) * m_without
    asks += miss * FETCH_CUSTODY   # the walk stops at the first answer; upper bound is 3 asks after a signer miss
    return 1 - miss * mm, asks


def section_l() -> None:
    h1("L. CC's pinned custody order: budgets, grinding, false device_class")
    misses_s = 1e6 * FETCH_PER_H / 3600 * (1 - walk_random(1_000_000, 0, 0.02)[0])
    h2("L1. Pinned fetch order (signer, first 3, one seat) under owner-budget refusals b, k = 4")
    rows = []
    for b in (0.0, 0.1, 0.2, 0.3):
        f1, _ = pinned_walk(b)
        f2, _ = pinned_walk(b, signer=False)
        rows.append([pct(b, 0), pct(f1, 4), pct(1 - f1, 4), f"{misses_s * (1 - f1):,.1f}/s",
                     pct(f2, 4), f"{misses_s * (1 - f2):,.1f}/s"])
    table(["refused b", "found by peers", "to seat", "seat load @1M", "no signer route: found", "seat load"], rows)
    print(f"seat load = misses at the proxy ({misses_s:,.0f}/s at 1M) x share reaching the seat; it is served only if "
          "the seat holds the row (seats as replicas), else the row is unavailable for that fetch.")

    h2("L2. Grinding one chosen row: the attacker takes the first 3 places (the only custodians ever asked)")
    rows = []
    for n in (10_000, 100_000, 1_000_000):
        ec = CUSTODY_SHARE * n
        for places in (3, K_CUSTODY):
            tries = places * ec
            rows.append([fmt_n(n), f"{ec:,.0f}", places, f"{tries:,.0f}", f"{tries * KEYGEN_S:.1f} s",
                         f"{tries * SHA_S * 1e3:.1f} ms", places, places])
    table(["N", "rank set", "places taken", "hash tries", "core time (keygen/try)", "(cheap kid)", "owners", "nodes"], rows)
    print("each try beats every honest rank with chance 1/(rank set + 1); the cap of one place per owner costs the "
          "attacker one minted owner per place, nothing else. Unavailable then needs only the signer's node offline "
          f"(a phone signer is offline {pct(1 - phone_elig())} of the time) and no seat holding the row.")
    print("A withdrawal or supersession is kept by the old row's custodians too, so capturing an OLD row's first three "
          "places also hides its withdrawal from everyone who looks it up by the old row.")

    h2("L3. Owner-age (and node-age) condition D against grinding, and what D costs honest owners")
    rows = []
    for d in (0, 1, 7, 30, 90):
        young_slow = 1 - math.exp(-0.001 * d)
        young_fast = 1 - math.exp(-0.01 * d)
        rows.append([f"{d} d", f"3 owners aged {d} d, once", f"{d} d lead, then any row",
                     f"rows younger than {d} d", pct(young_slow, 1), pct(young_fast, 1),
                     f"{1 / (1 - young_fast):.2f}x"])
    table(["D", "owner-age only: cost", "owner + node age: cost", "node age protects", "honest owners shut out (0.1%/d growth)",
           "(1%/d growth)", "custody load on the rest (1%/d)"], rows)
    print("owner age alone bounds nothing: three aged owners are bought once and reused, each new chosen row costs "
          "only the hash tries above. Node age >= D stops grinding only for rows whose custody key did not exist D "
          "days ago (a fresh row's id is not predictable); old rows, and so their withdrawals, stay capturable.")
    print("what bounds it: a rank salt the attacker cannot know when its nodes are made (a per-period beacon, with "
          "node age >= one period). Then capture is random: P(first 3 all attacker owners) = s_o^3 per row per period.")
    rows = [[pct(so, 0), sci(so ** 3), sci(so ** K_CUSTODY)] for so in (0.01, 0.05, 0.2)]
    table(["attacker share of eligible owners", "first 3 captured", f"all {K_CUSTODY} captured"], rows)

    h2("L4. False device_class: one owner registers many 'server' nodes (share s of the rank set), they withhold")
    rows = []
    for sh in (0.01, 0.05, 0.2):
        q_cap = 1 - (1 - sh) ** FETCH_CUSTODY           # its best node lands in the first 3; one place at most
        f_cap, _ = pinned_walk(0.0, att_first3=q_cap)
        # without the cap the same nodes could take several places: first-3 all attacker with s^3
        all3 = sh ** FETCH_CUSTODY
        f_nocap = (1 - all3) * f_cap + all3 * (1 - (1 - A_AUTHOR))
        rows.append([pct(sh, 0), pct(q_cap, 1), pct(f_cap, 5), f"{misses_s * (1 - f_cap):,.2f}/s", "0",
                     sci(all3), pct(f_nocap, 3), f"{misses_s * (1 - f_nocap):,.0f}/s"])
    table(["s", "rows it sits in (cap)", "found (cap)", "seat load @1M", "all-Sybil rows (cap)",
           "all-Sybil rows (no cap)", "found (no cap)", "seat load"], rows)
    print("with the cap, one owner never holds two of a row's places: it costs a Miss ask in the rows it sits in and "
          "no row becomes unavailable. Left over: the multi-owner shape of L2 (one minted owner per place).")
    h2("L5. Local demotion of a custodian that held a claim and answered Miss")
    print("per node: the asker pays one wasted ask per attacker NODE before it skips it, i.e. up to s x rank set "
          "asks (10k at s = 5%, N = 1M); per owner: one wasted ask per attacker OWNER, so a 1-owner attack costs each "
          "asker one ask, and an L2 attack costs 3 asks per chosen row per asker. Demotion only reorders within the "
          "pinned 4 + 1 asks; it cannot recover a row whose first three are all attacker.")
    print("uptime demotion alone does not help: a withholder is up and answers. The honest cost of per-owner demotion "
          "is a false positive on an owner with one node over budget, which the asker cannot tell from withholding.")


# --------------------------------------------------------------------------
# M. The complete X-Wing directory copy (CC 5.4.6)
# --------------------------------------------------------------------------
XWING_KEY = 1_216            # [CC 5.4.6] bytes per X-Wing public key in the directory
DIR_ROW_WIRE = XWING_KEY + 3_309 + 64 + 300   # [assumption] key inside a signed row: ML-DSA-65 + Ed25519 sigs + fields
KEY_CHURN_DAY = 2 / 90       # [assumption] new keys + rotations per node per day
PHONE_STORE_BUDGET = 500e6   # [assumption]
HOME_STORE_BUDGET = 10e9     # [assumption]
CELL_MONTH_BUDGET = 1e9      # [assumption] metered data a phone may spend on the directory per month


def section_m() -> None:
    h1("M. The complete X-Wing directory copy every L1 peer keeps (CC 5.4.6)")
    print("Sections A, D and G did NOT assume this copy. W1 assumed only the eligible id set (32 B x 0.3N); proxy "
          "load counted row asks, not directory sync. With the copy, the id set comes free; the sync is new load.")
    links_phone = K_HOME * 1_400 * RHO
    links_cell = K_HOME * 350 * RHO
    links_home = K_HOME * 2_800 * RHO
    rows = []
    for n in (10_000, 100_000, 1_000_000):
        store = n * XWING_KEY
        first = n * DIR_ROW_WIRE
        churn = n * KEY_CHURN_DAY * DIR_ROW_WIRE
        rows.append([fmt_n(n), f"{store / 1e6:,.0f} MB", f"{first / 1e6:,.0f} MB",
                     f"{first / links_phone / 86_400:.1f} d", f"{first / links_home / 86_400:.1f} d",
                     f"{churn / 1e6:.1f} MB/d", pct(churn / 86_400 / links_phone, 1), pct(churn / 86_400 / links_cell, 0),
                     f"{churn * 30 / 1e9:.2f} GB"])
    table(["N", "stored keys", "first sync (rows)", "first sync, phone wifi", "home", "churn", "of phone-wifi real budget",
           "of cellular", "per month"], rows)
    print("first sync and churn ride the node's 2 homing links at its class's real rate (rho 0.5); a stranger cannot "
          "use the directory until its first sync ends.")
    per_node_s = KEY_CHURN_DAY * DIR_ROW_WIRE / 86_400
    rows = []
    for name, val in (("phone storage 500 MB", PHONE_STORE_BUDGET / XWING_KEY),
                      ("home storage 10 GB", HOME_STORE_BUDGET / XWING_KEY),
                      ("phone-wifi churn <= 10% of 2 links", 0.1 * links_phone / per_node_s),
                      ("cellular churn <= 10% of 2 links", 0.1 * links_cell / per_node_s),
                      ("cellular 1 GB/month", CELL_MONTH_BUDGET / 30 / (KEY_CHURN_DAY * DIR_ROW_WIRE)),
                      ("first sync on phone wifi <= 1 h", 3_600 * links_phone / DIR_ROW_WIRE),
                      ("first sync on home <= 1 h", 3_600 * links_home / DIR_ROW_WIRE)):
        rows.append([name, fmt_n(val)])
    table(["budget", "breaks above N"], rows)

# --------------------------------------------------------------------------
# N. Second opinion and secret shopper against the ground row (pinned rank and order)
# --------------------------------------------------------------------------
PERIOD_S = 86_400          # [assumption] beacon / probe period
T_PROP_S = 60.0            # [assumption] a shared verdict row reaches askers in two rounds
T_REG_S = 600.0            # [assumption] mint an owner, bind a node, announce its route and occurrence
CLAIM_BYTES = 3_700        # [assumption] one signed holding claim (hybrid signature)


def seq(ps: list[float]) -> tuple[float, float]:
    """Asks in order with success chances ps: (find, mean asks)."""
    miss, asks = 1.0, 0.0
    for p in ps:
        asks += miss
        miss *= 1 - p
    return 1 - miss, asks


def section_n() -> None:
    h1("N. Second opinion and secret shopper (pinned rank, eligibility and order)")
    a, au = A_CUSTODIAN, A_AUTHOR
    print("variants: base = signer, first 3 of the custody order; (a) third ask to a claim-holder picked with local "
          "randomness from the row's in-force claims; (b) third place ranked with a per-period beacon salt. The seat "
          "is assumed NOT to hold the row (referral-only); unavailable = every ask fails.")
    h2("N1. Find rate (signer route held) / P(unavailable) / asks per miss")
    rows = []
    for sh in (0.01, 0.05, 0.2):
        h = (1 - sh) * a
        cases = [
            ("random owners, base", [au, h, h, h]),
            ("random owners, (a) or (b)", [au, h, h, h]),
            ("ground row, base", [au, 0, 0, 0]),
            ("ground, (a) claims persist", [au, 0, 0, a * 4 / 7]),
            ("ground, (a) +10 minted claims", [au, 0, 0, a * 4 / 17]),
            ("ground, (a) claims follow rank", [au, 0, 0, a * 1 / 4]),
            ("ground, (b) beacon place", [au, 0, 0, h]),
            ("ground, (b) two beacon places", [au, 0, h, h]),
        ]
        for name, ps in cases:
            f, k = seq(ps)
            fa, _ = seq(ps[1:])
            rows.append([pct(sh, 0), name, pct(f, 3), sci(1 - f), pct(fa, 3), f"{k:.2f}"])
    table(["attacker owners", "case", "find", "P(unavailable)", "find, no signer route", "asks/miss"], rows)
    print("'claims persist' = the 4 honest holders placed before the grind keep in-force claims (7 claims, 3 attacker); "
          "'follow rank' = only the current top k may claim (1 honest of 4). Minting claims needs one owner + node per "
          "claim; N6 challenges cost it nothing, since it really holds the row: possession is not service.")
    h2("N1b. Extra load per 1M nodes")
    rows_n = 1e6 * ROWS_PER_NODE
    ec = CUSTODY_SHARE * 1e6
    misses_s = 1e6 * FETCH_PER_H / 3600 * (1 - walk_random(1_000_000, 0, 0.02)[0])
    print(f"  (a): the asker needs the row's claim set: one more lookup for every miss that reaches the third ask "
          f"(every fetch of a ground row; {pct((1 - au) * (1 - a) ** 2, 4)} of honest misses), answered by whoever holds claims. If the custodians answer it, "
          "the attacker filters out the honest claims. A seat index of all claims is "
          f"{rows_n * K_CUSTODY * CLAIM_BYTES / 1e9:,.0f} GB per seat. N6 challenges of every claim once a period: "
          f"{rows_n * K_CUSTODY / PERIOD_S:,.0f}/s federation-wide.")
    print(f"  (b): each period, one place per row moves: {rows_n:,.0f} row copies per period = "
          f"{rows_n * ROW_BYTES / PERIOD_S / 1e6:.2f} MB/s federation-wide, {rows_n / ec:.0f} rows "
          f"({rows_n / ec * ROW_BYTES / 1e3:.0f} KB) per custody node per day; plus one signed beacon row per period.")

    h2("N2. Secret shopper: probe rate to catch one withholder of one chosen row within one period, 99%")
    rows = []
    for t in (3_600, 86_400):
        probes = math.log(100) * rows_n / t
        asks = 3 * probes
        rows.append([f"{t // 3600} h", f"{probes:,.0f}/s", f"{asks:,.0f}/s", f"{asks * C_HEAD_S:.1f}",
                     f"{asks * 0.3e-3:.1f}", f"{asks * ROW_BYTES / 1e6:.1f} MB/s", f"{asks / ec:.3f}/s"])
    table(["period", "probes", "custody asks", "seat cores (new link)", "(standing)", "bytes", "per custody node"], rows)
    print("probes sample rows uniformly (the prober cannot know which row is ground): ln(100) x R probes per period, "
          "each asking all three places. It catches only indiscriminate withholding: an attacker that withholds only "
          "from its victim's proxy is never caught unless probes ride through that same proxy.")
    print(f"miss-triggered audit instead: probe the first three of exactly the rows whose fetch fell to the seat: "
          f"load = the seat fallback rate (L1, 0 to 65/s at 1M), catch ~ 1 per incident.")

    h2("N2b. What 'caught' does: time until the row is available again, and the re-grind race")
    regrind = 3 * ec * KEYGEN_S
    rows = []
    for name, detect in (("shopper, 1 d period", 86_400 / 2), ("shopper, 1 h period", 1_800),
                         ("miss-triggered / signed Miss", 30.0)):
        cycle = detect + T_PROP_S
        rows.append([name, "never (others keep asking the same 3)", f"{cycle / 60:.1f} min",
                     f"{3 * 86_400 / cycle:,.0f}", f"{3 * 86_400 / cycle * 7:,.0f}"])
    table(["detection", "local only: available again", "shared: verdict cycle", "aged owners burned per day of denial",
           "stock for 7 days"], rows)
    print("shared, no stock: available again after one cycle, unavailable again T_REG (10 min) later; with a stock of "
          "pre-ground nodes (ranks 1..m all its own) the row stays unavailable while the stock lasts.")
    print(f"re-grind of three places at 1M: {regrind:.0f} s of keygen; the attacker pre-registers a stock (ranks 1..m all "
          f"its own), so the next three are ready when a verdict skips the first: re-grinding beats re-placement "
          f"({TX_H} h) every time, and denial lasts while its stock of owners lasts. With owner age >= D, the stock must "
          "be minted D days ahead: owner age now prices the attack, because each verdict burns 3 owners.")
    print("local only: the pinned order has no fourth ask, so even the prober still cannot fetch the row.")
    h2("N2c. What a shared verdict opens")
    print("  framing: an unsigned 'X answered Miss' report lets anyone frame any node. A verdict must carry X's own "
          "signatures: X's in-force claim on the row plus X's signed Miss for the row, bound to the asker's nonce and "
          "time. That pair cannot be forged, so framing needs X's key.")
    print("  over budget: a node over budget never claimed the row, so its Miss contradicts nothing and is not counted. "
          "A node that lost the row must withdraw its claim (signed) before answering; a Miss under an in-force claim "
          "is then always the node's own fault.")
    print("  the hole: a ground node that never claims answers an unsigned Miss legally, as an over-budget node does. "
          "The pinned order still asks it (rank is over eligible nodes, not claim-holders), so the attacker withholds "
          "without ever being caught.")

    h2("N3. Cheapest rule without the beacon")
    print(f"  close the hole: a ranked node with no in-force claim answers a signed 'no claim' and does not use up one "
          f"of the three asks; the walk goes on down the rank, up to k + 3 = {K_CUSTODY + 3} nodes. A withholder must "
          "then either claim (and be caught by the signed-Miss pair) or not claim (and be skipped). The attack then "
          f"needs {K_CUSTODY + 3} places that never claim: {K_CUSTODY + 3} owners and {(K_CUSTODY + 3) * ec:,.0f} tries at "
          "1M, reusable, because nothing gets burned. So no rule without unpredictability closes it; this one raises "
          "the price from 3 to 7 owners.")

# --------------------------------------------------------------------------
# O. The period value (CC 6.1.9 census composite) and the questions CC holds the rank on
# --------------------------------------------------------------------------
# Read from CIRISConstitution rc24-seat-relief f5dff079: 6.1.9 (two aggregators per class per period, drawn by
# H(period || class) but not gated; composite = partial_a + partial_b, both carry member_commitment over accepted
# tokens; k floor 10); 2.6.1.11 (receipts are COSE receipts in each Transparency Service's own log with iat;
# receipt_quorum = floor(|TS|/2) + 1); 5.4.x custody text (ten places in turn; a row that ends another ranks under
# that row's custody key as well as its own; the fetch stops at the first node that serves).
N_CLASSES = 8   # [assumption] census classes per period


def capture_share(s2: float, c: float, rule: str) -> float:
    """Long-run share of periods in which a chosen row's two salted places are both attacker-held.
    s2 = P(both, under a fresh unpredictable value); c = share of periods one lying seat can contest."""
    if rule == "unsalted":       # no composite -> the pinned rank -> the L2 ground attack works in that period
        return c + (1 - c) * s2
    if rule == "freeze last":    # the liar contests to keep a lucky draw
        return s2 / (1 - c + c * s2)
    if rule == "chain":          # H(last || t): known ahead, so the liar contests when that known value suits it
        return (1 - c) * s2 + c * (s2 + (1 - s2) * s2)
    raise ValueError(rule)


def first_server_attacker(s_: float, a: float, ground_first: int, salted_first: int) -> float:
    """P(the first place that serves is the attacker's). Places in fetch order: `salted_first` salted places
    (attacker with chance s_), then pinned places of which the first `ground_first` are ground (attacker)."""
    p_reach = 1.0
    out = 0.0
    for _ in range(salted_first):
        out += p_reach * s_
        p_reach *= (1 - s_) * (1 - a)
    if ground_first > 0:
        return out + p_reach
    return out + p_reach * s_ / (s_ + (1 - s_) * a)


def walk_ten(b: float, s_: float, asks: int, k: int = K_CUSTODY, signer: bool = True) -> tuple[float, float]:
    """Fetch over the custody order under budget refusals b and a random attacker share s_ (attacker places accept
    and withhold). Holders are the first k acceptors. Returns (find, mean asks)."""
    a = A_CUSTODIAN
    miss = 1.0
    n_asks = 0.0
    if signer:
        n_asks += 1
        miss *= 1 - A_AUTHOR
    dist = {0: miss}
    for _ in range(asks):
        nxt: dict[int, float] = {}
        for j, pr in dist.items():
            if j >= k:
                nxt[j] = nxt.get(j, 0.0) + pr
                continue
            n_asks += pr
            ref = (1 - s_) * b
            att = s_
            hon = (1 - s_) * (1 - b)
            nxt[j] = nxt.get(j, 0.0) + pr * ref
            nxt[j + 1] = nxt.get(j + 1, 0.0) + pr * (att + hon * (1 - a))
        dist = nxt
    return 1 - sum(dist.values()), n_asks


def section_o() -> None:
    h1("O. The period value, node age, the withdrawal path, and three places against ten")
    seats_c = {sv: 2 / sv for sv in (3, 9)}
    h2("O1. Which composite, and a period with none: share of periods a chosen row's two salted places are attacker-held")
    print("one lying seat contests (forces no standing composite) only in periods it aggregates the chosen class: "
          f"c = 2/S for one class (S=3: {pct(2 / 3, 0)}, S=9: {pct(2 / 9, 0)}); for a hash over all {N_CLASSES} classes "
          f"c = 1-(1-2/S)^{N_CLASSES} (S=9: {pct(1 - (7 / 9) ** N_CLASSES, 0)})")
    rows = []
    for so in (0.01, 0.05, 0.2):
        s2 = so * so
        r = [pct(so, 0), sci(s2)]
        for rule in ("unsalted", "freeze last", "chain"):
            for sv in (3, 9):
                r.append(sci(capture_share(s2, seats_c[sv], rule)))
        r.append(sci(capture_share(s2, 1 - (7 / 9) ** N_CLASSES, "chain")))
        rows.append(r)
    table(["attacker owners", "no liar", "unsalted S=3", "S=9", "freeze last S=3", "S=9", "chain S=3", "S=9",
           "chain, all-class hash S=9"], rows)
    print("chain = salt_t = H(salt_last || t), with the eligible set frozen at the last standing composite, so a "
          "node made after it never ranks and a known future value cannot be ground against.")
    pairs9 = 1 / math.comb(9, 2)
    print(f"a colluding PAIR of aggregators can vary the accepted token set: 2^d candidate values per period. With G "
          f"candidates, P(both salted places) = 1-(1-s^2)^G; at s = 5%, G = 10,000 gives "
          f"{pct(1 - (1 - 0.0025) ** 10_000, 1)}. Two liar seats of 9 are drawn together for one class in "
          f"{pct(pairs9, 1)} of periods.")

    h2("O2. Node age: what a LYING seat holding aged owners can take")
    ec = CUSTODY_SHARE * 1e6
    print(f"  L/N assumed an honest beacon and an age every reader judges alike, with no backdating. Neither "
          "candidate was modelled there.")
    print(f"  (a) Transparency Service receipt, occurrence before composite in the same log: a lying TS that delays "
          f"logging the composite can grind after seeing it and log its new nodes first. That takes every place it grinds "
          f"for chosen rows, {ec:,.0f} keygens per place at 1M, one aged owner each. Requiring the receipt_quorum "
          "(a strict majority of TSs, each ordering the composite after the occurrence) takes that power from one TS.")
    hon_min = ec   # hashes to recompute the honest minimum under a new value
    print(f"  (b) eligible-set commitment inside the composite: a single liar aggregator cannot publish alone (both "
          f"partials must agree); it can only contest (O1). A liar PAIR can choose the set: it drops honest nodes "
          f"ranked above its own, or adds ground nodes, and each variant is a fresh value. One salted place costs about "
          f"{ec:,.0f} variants x {hon_min:,.0f} rank hashes = {ec * hon_min * SHA_S:,.0f} core-s at 1M; but dropping honest "
          "nodes needs no grinding at all, unless readers recompute the set from their own rows (and then it is (a) again).")
    print("  so (a) with the receipt quorum is the stronger, and it keeps node ids out of the census.")

    h2("O3. The withdrawal path: fetches that receive the row but not what ended it")
    a = A_CUSTODIAN
    f0 = 1 - A_AUTHOR
    rows = []
    for so in (0.01, 0.05, 0.2):
        second_fail = so + (1 - so) * (1 - a)
        r = [pct(so, 0)]
        for ground in (0, 3):
            pinned = first_server_attacker(so, a, ground, 0)
            one = first_server_attacker(so, a, ground, 1)
            two = first_server_attacker(so, a, ground, 2)
            one_2nd = one * second_fail
            r += [pct(f0 * pinned, 2), pct(f0 * one, 2), pct(f0 * two, 2), pct(f0 * one_2nd, 3)]
        rows.append(r)
    table(["attacker owners", "random: pinned", "1 salted first", "2 salted first", "1 salted + 2nd ask",
           "ground: pinned", "1 salted first", "2 salted first", "1 salted + 2nd ask"], rows)
    print(f"x P(signer offline) = {pct(f0)}; with no signer route, divide by it. Salted places must come FIRST in the fetch "
          "order: a salted place behind a ground one changes nothing. The second ask goes to a salted custodian other "
          "than the one that served, for what has ended the row.")
    misses_s = 1e6 * FETCH_PER_H / 3600 * (1 - walk_random(1_000_000, 0, 0.02)[0])
    print(f"cost of the second ask: one small ask per served fetch, {misses_s:,.0f}/s at 1M "
          f"({misses_s / ec:.3f}/s per custody node), answered 'nothing ended it' almost always. It is a negative, so it "
          "is not provable, as a revocation check is not.")

    h2("O4. Three places against ten under budget refusals (CC rejects the budget floor: b is real)")
    rows = []
    for b in (0.0, 0.1, 0.3):
        for so in (0.0, 0.05, 0.2):
            f3, a3 = walk_ten(b, so, 3)
            f10, a10 = walk_ten(b, so, 10)
            rows.append([pct(b, 0), pct(so, 0), pct(f3, 4), f"{a3:.2f}", pct(f10, 4), f"{a10:.2f}"])
    table(["refused b", "attacker owners", "3: find", "3: asks/miss", "10: find", "10: asks/miss"], rows)
    print(f"attacker cost to deny a chosen row, unsalted: 3 places (3 owners, {3 * ec:,.0f} tries) for 3 asks; "
          f"k = {K_CUSTODY} places ({K_CUSTODY} owners, {K_CUSTODY * ec:,.0f} tries) for 10 asks, because only the first "
          "k acceptors hold and the rest of the ten answer a miss. Salted: it cannot choose; see O1 and O3.")


def main() -> None:
    print("CIRISEdge seat relief model, edge v47.4.1; seed", SEED)
    section_a()
    section_b()
    sim = section_s()
    section_c(sim)
    section_d(sim)
    section_e()
    section_f(sim)
    section_ceiling(sim)
    section_g()
    section_h()
    section_i()
    section_j()
    section_k()
    section_l()
    section_m()
    section_n()
    section_o()


if __name__ == "__main__":
    main()
