#!/usr/bin/env python3
"""Shaped links at a layer-2 relay under CC's guard-link candidate (seeded simulation).

Model (CC 5.4.6, candidate of 2026-12-15):
- R relays dealt round-robin to three layers (deal index j -> layer j mod 3), so
  n1 = ceil(R/3), n2 = ceil((R-1)/3), n3 = floor(R/3).
- Layer 1 holds no layer links.
- EVERY relay (any layer) holds g guard links into layer 2: the g lowest
  SHA-256(domain || guard || b || e) over b in layer 2 (b != itself). With a uniform
  hash this is a uniform random g-subset; the simulation draws it directly.
- Layer 2 -> 3 by the accepted formula: each layer-2 relay links to min(D, n3) layer-3
  relays (in-degree at layer 3 at most D+1, not counted here).
Count at a layer-2 relay b = DISTINCT neighbours: guards that picked b, b's own g guard
picks (a mutual pick is one link), and its min(D, n3) layer-3 links.

Usage: python3 -I guard_links.py   (seed fixed; prints a markdown table)
"""
import math
import numpy as np

SEED = 20261215
CONFIGS = [(1, 3), (1, 2), (2, 2)]
TRIALS = {9: 200_000, 30: 100_000, 100: 20_000, 1000: 2_000}


def sizes(r):
    return math.ceil(r / 3), math.ceil((r - 1) / 3), r // 3


def picks(rng, r, n2, g):
    """(r, g) picks into layer 2 (indices 0..n2-1); relays 0..n2-1 are layer 2 and
    never pick themselves."""
    out = np.empty((r, g), dtype=np.int64)
    is_l2 = np.arange(r) < n2
    # pool size per relay: n2 - 1 for a layer-2 relay, n2 otherwise
    pool = np.where(is_l2, n2 - 1, n2)
    a = (rng.random(r) * pool).astype(np.int64)
    if g == 2:
        b = (rng.random(r) * (pool - 1)).astype(np.int64)
        b = b + (b >= a)
        cols = [a, b]
    else:
        cols = [a]
    for k, c in enumerate(cols):
        # skip self for layer-2 relays: map index >= self up by one
        c = c + (is_l2 & (c >= np.arange(r)))
        out[:, k] = c
    return out


def run(r, g, d, trials, rng):
    n1, n2, n3 = sizes(r)
    out_l3 = min(d, n3)
    per_relay = []
    per_max = []
    load_ratio = []
    for _ in range(trials):
        p = picks(rng, r, n2, g)
        indeg = np.bincount(p.ravel(), minlength=n2)  # guards (any layer) that picked b
        # mutual picks among layer-2 relays: b picked b' and b' picked b
        own = p[:n2]
        m = np.zeros((n2, n2), dtype=bool)
        rows = np.repeat(np.arange(n2), g)
        m[rows, own.ravel()] = True
        mutual = (m & m.T).sum(axis=1)  # own picks that also picked b back
        # layer-2 -> 3 partners by the accepted formula; relays n2..n2+n3-1 are layer 3.
        # A layer-3 partner that also picked b as its guard link is the SAME link.
        o = int(rng.integers(n3))
        i = np.arange(n2)[:, None]
        k = np.arange(out_l3)[None, :]
        part = n2 + (o + i * d + k) % n3  # (n2, out_l3) relay indices
        picked_b = p[part]  # (n2, out_l3, g): what each partner picked
        dup = (picked_b == np.arange(n2)[:, None, None]).any(axis=2).sum(axis=1)
        total = indeg + g - mutual + out_l3 - dup
        per_relay.append(total)
        per_max.append(total.max())
        load_ratio.append(indeg.max() / indeg.mean())
    per_relay = np.concatenate(per_relay)
    per_max = np.array(per_max)
    load_ratio = np.array(load_ratio)
    return {
        "R": r, "g": g, "D": d, "n": (n1, n2, n3),
        "mean": per_relay.mean(),
        "p999": np.quantile(per_relay, 0.999),
        "max_seen": per_relay.max(),
        "netmax_p50": np.quantile(per_max, 0.5),
        "netmax_p999": np.quantile(per_max, 0.999),
        "over8": (per_max > 8).mean(),
        "load_p50": np.quantile(load_ratio, 0.5),
        "load_p999": np.quantile(load_ratio, 0.999),
        "reach": min(g * d, n3) / n3,
        "abs_worst": r - 1,
    }


def main():
    rng = np.random.default_rng(SEED)
    print("| g | D | R | layers | mean | p99.9 one relay | max seen | worst relay/epoch p50 | p99.9 | P(some L2 relay > 8) | max/mean guard load p50 | p99.9 | exits reachable per sender (g*D/n3) | absolute worst (R-1) |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for g, d in CONFIGS:
        for r, t in TRIALS.items():
            s = run(r, g, d, t, rng)
            print(f"| {g} | {d} | {r} | {s['n']} | {s['mean']:.2f} | {s['p999']:.0f} | {s['max_seen']} | "
                  f"{s['netmax_p50']:.0f} | {s['netmax_p999']:.0f} | {s['over8']:.3f} | "
                  f"{s['load_p50']:.2f} | {s['load_p999']:.2f} | {s['reach']:.2f} | {s['abs_worst']} |")


if __name__ == "__main__":
    main()
