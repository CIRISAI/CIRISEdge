#!/usr/bin/env python3
"""R35 BUDGET — a discrete-time simulation of edge's egress budget
(src/transport/egress_budget.rs, release/45.3.1 851909ee) on one capped
publisher uplink, for the optimisation sweep TLC cannot do.

    python3 budget_sim.py [--sweep]

The publisher sends one copy (30 Hz x 600 B, about 360 kbit/s on the wire
with its chunking and per-chunk overhead) to its kept child (G8 keeps one
direct child; the others hear it through relays), plus call control that
grows with N (offers, stamps, proofs: CTRL_PER_MEMBER bits/s a member),
never held. The uplink is one FIFO drained at the cap. The budget observes
once a watch tick (250 ms) the send-clock backlog: the age of the kept leg's
oldest unproved control message less the RTT floor; a message is proved one
return path after it is delivered; nothing outstanding reads as clear.
STALE drops media while that reading is over 800 ms. Phases: 45 s baseline,
90 s capped, 60 s lifted (as the server av_mesh matrix).
"""
import itertools
import statistics
import sys
from collections import deque

DT = 0.01                       # 10 ms steps
FRAME_BITS = 12_000           # one 600 B frame on the wire: ~3 chunks of ~246 B + ~286 B overhead each (360 kbit/s at 30 Hz)
FPS = 30
CTRL_PER_MEMBER = 3_200         # bits/s per member: offers, stamps, proofs
RTT_FLOOR = 0.05                # s, the leg's min RTT
RETURN = 0.025                  # s, the proof's way back (uncapped peer)
WATCH = 0.25
BASE, CAPPED, LIFTED = 45.0, 90.0, 60.0
UNCAPPED = 20_000_000


class Params:
    def __init__(self, **kw):
        self.md_above = 0.4
        self.ai_below = 0.1
        self.md_factor = 0.7
        self.md_every = 0.5
        self.md_max = 1.0
        self.ai_floor = 8_000.0
        self.ai_div = 32.0
        self.fast_after = 5.0
        self.fast_div = 8.0
        self.min_bps = 64_000.0
        self.depth = 0.25
        self.lift_after = 3.0
        self.lift_use = 0.6
        self.lift_force = 1.0           # 45.3.1
        self.video_reserve = 0.04
        self.stale = 0.8
        self.cut_from = "rate"          # "rate" (as built) | "delivered"
        self.deliv_frac = 0.9           # cut_from=delivered: R <- frac x delivered rate
        self.ai_target = None           # None | "delivered": AI capped at delivered x ai_cap
        self.ai_cap = 1.1
        self.room = False               # R35b: the room as the field runs it: P uploads its own
                                        # N-1 copies plus relayed copies until G8 sheds to one
                                        # direct child, and its admission re-grows copies after
                                        # the uplink reads drained for regrow_s
        self.relay_copies = None        # relayed copies before the shed (default N-2)
        self.regrow_s = 5.0
        self.other_bps = 0.0            # R35b: P's other uplink load in the cap, never held by
                                        # the budget (relayed copies, C3, FIRST identity rows,
                                        # resources): ~140 kbit/s offered in the field's drain
        self.pace = None                # R35c: leviculum's scheduler between edge and the kernel
                                        # FIFO, paced at pace x R (None: no scheduler stage);
                                        # control first, media head-dropped past 800 ms
        self.pace_when_clear = True
        self.pace_plus_other = False    # pace at pace x (R + the unbudgeted load)
        self.read_from = "channel"      # "channel" (as built: aged from the Channel send, so the
                                        # scheduler's own queue reads as backlog) | "wire" (aged
                                        # from when the scheduler hands it to the kernel)     # False: unpaced while the reading is clear (< 100 ms)
        self.copies = None              # fixed direct-child copies (no room dynamics)
        self.report_every = 1.0         # est="child": the child's received-rate report cadence
        self.agg = "kept"               # "kept" | "max" | "min" | "loweronly" over direct children
        self.liar = False               # one direct child reports what it was sent
        self.liar_copy = 1              # which: 0 = the kept child, 1 = a sibling
        self.est = "ideal"              # the delivered-rate estimator behind "delivered":
                                        # "ideal" (bytes leaving the FIFO), "proved" (leviculum
                                        # bytes_delivered: counted at proof time on the kept leg),
                                        # "verdict" (EgressWindow.capacity_bps: 0.75 x p10 over
                                        # refusal windows, >= 5 windows, >= 3 refusing), "slope"
        self.__dict__.update(kw)


def run(p, cap, n, seed=0):
    t = 0.0
    q = deque()                  # [send_t, bits_left, kind, bits]
    rate = None
    tokens = 0.0
    last_md = None
    clear_since = None
    used_win = deque()           # (t, bits) sent in the last 1 s
    used_against = None
    win_rate = None
    win_start = 0.0
    win_bits = 0.0
    used_bps = 0.0
    deliv = deque()              # (t, bits) media+ctrl delivered, last 1 s
    outstanding = deque()        # control send times, not yet proved
    proved_at = deque()          # (prove time, send time)
    import random
    rng = random.Random(seed)
    next_frame = rng.random() / FPS            # phases differ run to run
    next_ctrl = rng.random() * WATCH
    next_watch = WATCH + rng.random() * WATCH
    reading = None
    base_copies = (n - 1) + (n - 2 if p.relay_copies is None else p.relay_copies)
    copies = base_copies if p.room else (p.copies or 1)
    drained_since = None
    sheds = 0
    rx_copy = {0: deque(), 1: deque()}   # (t, bits) delivered per direct child copy
    tx_copy = {0: deque(), 1: deque()}   # (t, bits) sent per copy
    reports = {0: None, 1: None}         # (heard at, rate) as P last heard it
    next_report = 0.0
    pq = deque()                 # leviculum's scheduler queue (R35c)
    pcredit = 0.0
    proved_d = deque()           # (proof time, bits): bytes_delivered as leviculum counts it
    windows = deque()            # 1 s windows: (delivered bits, refused?) for "verdict"
    w_deliv = 0.0
    w_refused = False
    hist_read = deque()          # (t, reading) over the last second, for "slope"
    stats = dict(cap_ok=0, cap_frames=0, cap_late=0, cap_drop_budget=0, cap_drop_stale=0,
                 lift_t=None, max_age_deliv=0.0, rates=[], ages=[], lift_ok=0, lift_frames=0)
    total = BASE + CAPPED + LIFTED
    ctrl_bps = n * CTRL_PER_MEMBER + p.other_bps
    while t < total:
        capped = BASE <= t < BASE + CAPPED
        c = cap if capped else UNCAPPED
        phase = "cap" if capped else ("lift" if t >= BASE + CAPPED else "base")
        # refill
        if rate is not None:
            tokens = min(tokens + rate * DT, rate * p.depth)
        # window
        if t - win_start >= 1.0:
            used_bps = win_bits / (t - win_start)
            used_against = win_rate
            win_rate = rate
            win_start = t
            win_bits = 0.0
        # control: never held, one message a watch tick on the kept leg
        if t >= next_ctrl:
            bits = ctrl_bps * WATCH
            (pq if p.pace else q).append([t, bits, "c", bits])
            if not (p.pace and p.read_from == "wire"):
                outstanding.append(t)
            if rate is not None:
                tokens -= bits
            win_bits += bits
            next_ctrl += WATCH
        # media
        if t >= next_frame:
            next_frame += 1.0 / FPS
            if phase == "cap":
                stats["cap_frames"] += 1
            if phase == "lift":
                stats["lift_frames"] += 1
            if reading is not None and reading > p.stale:
                if phase == "cap":
                    stats["cap_drop_stale"] += 1
            else:
                for k in range(copies):        # copy 0 is the kept child's: the one heard
                    ok = rate is None or tokens - FRAME_BITS >= rate * p.video_reserve
                    if ok:
                        if rate is not None:
                            tokens -= FRAME_BITS
                        win_bits += FRAME_BITS
                        (pq if p.pace else q).append([t, FRAME_BITS, "m" if k == 0 else ("y" if k == 1 else "x"), FRAME_BITS])
                        if k in tx_copy and not p.pace:
                            tx_copy[k].append((t, FRAME_BITS))
                    elif phase == "cap" and k == 0:
                        stats["cap_drop_budget"] += 1
        # leviculum's scheduler: paced at pace x R, control first, media past
        # its age bound dropped at the head; unpaced with no budget
        if p.pace:
            clear_now = reading is None or reading < 0.1
            unpaced = rate is None or (not p.pace_when_clear and clear_now)
            prate = p.pace * (rate + (p.other_bps if p.pace_plus_other else 0.0)) if rate is not None else 0
            proom = 1e18 if unpaced else prate * DT + pcredit
            ctrl_items = [x for x in pq if x[2] == "c"]
            media_items = [x for x in pq if x[2] != "c"]
            out = []
            for x in ctrl_items + media_items:
                if x[2] != "c" and t - x[0] > p.stale:
                    continue                      # head-drop by age
                if proom >= x[3]:
                    proom -= x[3]
                    out.append(x)
                else:
                    break
            sent_ids = set(id(x) for x in out)
            pq = deque(x for x in pq if id(x) not in sent_ids and not (x[2] != "c" and t - x[0] > p.stale))
            if not unpaced:
                head = pq[0][3] if pq else 12_000      # bank no more than the next item needs
                pcredit = min(proom, max(head, 12_000))
            else:
                pcredit = 0.0
            for x in out:
                if x[2] in ("m", "y"):
                    tx_copy[0 if x[2] == "m" else 1].append((t, x[3]))   # sent = on the wire
                if x[2] == "c" and p.read_from == "wire":
                    x[0] = t                          # aged from the wire
                    outstanding.append(t)
                q.append(x)
        # the uplink drains
        room = c * DT
        while q and room > 0:
            head = q[0]
            take = min(room, head[1])
            head[1] -= take
            room -= take
            if head[1] <= 1e-9:
                q.popleft()
                age = t + DT - head[0] + 0.025
                deliv.append((t, head[3]))
                if head[2] in ("m", "y"):
                    rx_copy[0 if head[2] == "m" else 1].append((t, head[3]))
                proved_d.append((t + RETURN + 0.025, head[3]))
                if head[2] == "m":
                    if phase == "cap":
                        if age <= p.stale:
                            stats["cap_ok"] += 1
                        else:
                            stats["cap_late"] += 1
                            if t >= BASE + 5.0:
                                stats["late_steady"] = stats.get("late_steady", 0) + 1
                        stats["ages"].append(age)
                    if phase == "lift" and age <= p.stale:
                        stats["lift_ok"] += 1
                    stats["max_age_deliv"] = max(stats["max_age_deliv"], age)
                else:
                    proved_at.append((t + RETURN + 0.025, head[0]))
        while proved_at and proved_at[0][0] <= t:
            _, s = proved_at.popleft()
            if outstanding and outstanding[0] == s:
                outstanding.popleft()
        while deliv and deliv[0][0] < t - 1.0:
            deliv.popleft()
        while proved_d and proved_d[0][0] < t - 1.0 - RETURN - 0.025:
            proved_d.popleft()
        # observe, once a watch tick
        if t >= next_watch:
            next_watch += WATCH
            reading = (t - outstanding[0] - RTT_FLOOR) if outstanding else None
            if reading is not None and reading < 0:
                reading = 0.0
            b = reading or 0.0
            hist_read.append((t, b))
            if p.room:
                # G8: a stall (>= 400 ms) sheds to one direct child; drained
                # (< 100 ms) for regrow_s, admission re-grows a copy
                if b >= 0.4 and copies > 1:
                    copies = 1
                    sheds += 1
                    drained_since = None
                elif b < 0.1:
                    if drained_since is None:
                        drained_since = t
                    elif t - drained_since >= p.regrow_s and copies < base_copies:
                        copies += 1
                        drained_since = t
                else:
                    drained_since = None
            while hist_read and hist_read[0][0] < t - 1.0:
                hist_read.popleft()
            delivered_bps = sum(x[1] for x in deliv)
            if p.est == "child":
                win = max(p.report_every, 0.25)      # the child reports over its own period
                for k in (0, 1):
                    while rx_copy[k] and rx_copy[k][0][0] < t - win:
                        rx_copy[k].popleft()
                    while tx_copy[k] and tx_copy[k][0][0] < t - win:
                        tx_copy[k].popleft()
                if t >= next_report:
                    next_report += p.report_every
                    for k in (0, 1):
                        sent_k = sum(x[1] for x in tx_copy[k])
                        got_k = sum(x[1] for x in rx_copy[k])
                        val = sent_k if (p.liar and k == p.liar_copy) else got_k
                        reports[k] = (t, min(val, sent_k))   # believe no more than was sent
                vals = [reports[k][1] / max(sum(x[1] for x in tx_copy[k]), 1.0)
                        for k in (0, 1) if reports[k] is not None and tx_copy[k]]
                if p.agg == "kept":
                    vals = vals[:1]
                frac = None
                if vals:
                    frac = max(vals) if p.agg in ("max", "loweronly") else min(vals)
                delivered_bps = used_bps * min(frac, 1.0) if frac is not None else None
            if p.est == "proved":
                delivered_bps = sum(x[1] for x in proved_d if t - 1.0 <= x[0] <= t)
            # the meter's 1 s windows, for "verdict": a window refuses when the
            # Channel's window is full (the queue past 300 ms) or STALE dropped
            w_deliv += 0
            if b > 0.3:
                w_refused = True
            if abs((t % 1.0)) < WATCH / 2:
                windows.append((sum(x[1] for x in deliv), w_refused))
                w_refused = False
                while len(windows) > 30:
                    windows.popleft()
            if p.est == "verdict":
                delivered_bps = None
                if len(windows) >= 5:
                    ws = list(windows)
                    for start in range(0, len(ws) - 3 + 1):
                        run_ = ws[start:]
                        ref = [d for d, r in run_ if r]
                        if len(ref) >= 3 and len(ref) >= 0.05 * len(run_):
                            ref.sort()
                            rank = max(1, -(-len(ref) // 10))
                            delivered_bps = 0.75 * ref[rank - 1] / 0.9   # / deliv_frac: the
                            break                                       # verdict is the target
            if p.cut_from == "slope" or p.ai_target == "slope" or p.est == "slope":
                # no new signal: C ~ sent / (1 + the queue delay's growth per s)
                g = (b - hist_read[0][1]) / max(t - hist_read[0][0], WATCH)
                delivered_bps = used_bps / (1.0 + max(g, 0.0)) if used_bps else 0.0
            if b > p.md_above:
                clear_since = None
                if last_md is None or t - last_md >= min(max(b, p.md_every), p.md_max):
                    if p.agg == "loweronly" and p.est == "child":
                        base = rate if rate is not None else max(used_bps, p.min_bps)
                        rate = max(base * p.md_factor, p.min_bps)
                        if delivered_bps is not None:
                            rate = max(min(rate, delivered_bps * p.deliv_frac), p.min_bps)
                    elif p.cut_from in ("delivered", "slope") and rate is not None and delivered_bps is not None:
                        new = max(delivered_bps * p.deliv_frac, p.min_bps)
                        rate = min(rate, new) if rate is not None else new
                    else:
                        base = rate if rate is not None else max(used_bps, p.min_bps)
                        rate = max(base * p.md_factor, p.min_bps)
                    last_md = t
                    tokens = min(tokens, 0.0)
            elif b < p.ai_below:
                if clear_since is None:
                    clear_since = t
                if rate is not None:
                    clear_for = t - clear_since
                    unused = used_against is not None and used_bps < used_against * p.lift_use
                    if (clear_for >= p.lift_after and unused) or clear_for >= p.lift_force:
                        rate = None
                        tokens = 0.0
                    elif clear_for >= p.fast_after:
                        rate = rate + rate / p.fast_div
                    else:
                        rate = rate + max(rate / p.ai_div, p.ai_floor)
                    if p.agg == "loweronly" and p.est == "child":
                        if rate is not None and delivered_bps is not None:   # only ever lowers
                            rate = max(min(rate, delivered_bps * p.ai_cap), p.min_bps)
                    elif p.ai_target in ("delivered", "slope") and rate is not None and delivered_bps is not None:
                        rate = min(rate, max(delivered_bps * p.ai_cap, p.min_bps))
            else:
                clear_since = None
            if phase == "cap":
                stats["rates"].append(rate if rate is not None else -1)
            if phase == "lift" and stats["lift_t"] is None:
                demand = FPS * FRAME_BITS + ctrl_bps
                if rate is None or rate >= demand:
                    stats["lift_t"] = t - (BASE + CAPPED)
        t += DT
    cf = stats["cap_frames"]
    good_bits = stats["cap_ok"] * FRAME_BITS
    rates = [r for r in stats["rates"] if r >= 0]
    return dict(
        heard=stats["cap_ok"] / cf if cf else 0,
        goodput=good_bits / (cap * CAPPED),
        late=stats.get("late_steady", 0) / cf if cf else 0,      # past the onset's 5 s
        late_onset=(stats["cap_late"] - stats.get("late_steady", 0)) / cf if cf else 0,
        drop_budget=stats["cap_drop_budget"] / cf if cf else 0,
        drop_stale=stats["cap_drop_stale"] / cf if cf else 0,
        lift_s=stats["lift_t"],
        lift_heard=stats["lift_ok"] / stats["lift_frames"] if stats["lift_frames"] else 0,
        max_age=stats["max_age_deliv"],
        p95_age=sorted(stats["ages"])[int(0.95 * len(stats["ages"]))] if stats["ages"] else 0,
        rate_mean=statistics.mean(rates) if rates else 0,
        rate_sd=statistics.pstdev(rates) if rates else 0,
        unbudgeted=sum(1 for r in stats["rates"] if r < 0) / max(1, len(stats["rates"])),
        sheds=sheds,
    )


def fmt(r):
    return (f"heard {r['heard']:.2f} goodput {r['goodput']:.2f} late {r['late']:.3f} "
            f"onsetlate {r['late_onset']:.3f} "
            f"dropB {r['drop_budget']:.2f} dropS {r['drop_stale']:.2f} "
            f"lift {r['lift_s']} liftheard {r['lift_heard']:.3f} p95age {r['p95_age']:.2f} "
            f"rate {r['rate_mean']/1000:.0f}+-{r['rate_sd']/1000:.0f}k unbudg {r['unbudgeted']:.2f}")


if __name__ == "__main__":
    cases = [(300_000, 4), (300_000, 6), (250_000, 4), (250_000, 6)]
    print("as built (45.3.1):")
    for cap, n in cases:
        print(f"  cap {cap//1000} N={n}: {fmt(run(Params(), cap, n))}")
    if "--sweep" in sys.argv:
        best = []
        sig = [a for a in sys.argv if a.startswith("--signal=")]
        sig = sig[0].split("=", 1)[1] if sig else "delivered"
        grid = dict(md_factor=[0.7, 0.8, 0.9], md_above=[0.2, 0.3, 0.4],
                    lift_force=[1.0, 1e9], cut_from=["rate", sig],
                    deliv_frac=[0.9, 0.95],
                    fast_after=[0.25, 0.5, 1.0, 5.0], fast_div=[2.0, 4.0, 8.0, 10.0],
                    ai_target=[None, sig])
        keys = list(grid)
        for vals in itertools.product(*(grid[k] for k in keys)):
            kw = dict(zip(keys, vals))
            res = [run(Params(**kw), cap, n) for cap, n in cases]
            ok = all(r["late"] == 0 and r["lift_s"] is not None and r["lift_s"] <= 1.0 for r in res)
            score = min(r["goodput"] for r in res)
            best.append((ok, score, kw, res))
        best.sort(key=lambda x: (x[0], x[1]), reverse=True)
        print("best by min goodput, constraints: no delivered age > 800 ms; lift <= 1 s")
        for ok, score, kw, res in best[:6]:
            print(ok, f"{score:.2f}", kw)
            for (cap, n), r in zip(cases, res):
                print(f"    cap {cap//1000} N={n}: {fmt(r)}")
