#!/usr/bin/env python3
"""Bounded-load guard assignment: guards in hash order, each takes its g lowest-hash
layer-2 relays whose guard in-load < cap = ceil(R*g/n2). Seeded. Counts guards that
found no slot under the cap (fallback: lowest-hash relay, over the cap)."""
import math
import numpy as np
rng = np.random.default_rng(20261215)
def sizes(r): return math.ceil(r/3), math.ceil((r-1)/3), r//3
print("| g | D | R | cap | worst links at a layer-2 relay (upper bound) | P(any > 8) | guards forced over cap |")
print("|---|---|---|---|---|---|---|")
for g, d in [(1, 3), (1, 2), (2, 2)]:
    for r, t in [(9, 20000), (30, 20000), (100, 5000), (1000, 300)]:
        n1, n2, n3 = sizes(r)
        cap = math.ceil(r * g / n2)
        worst = 0; over = 0; forced = 0
        for _ in range(t):
            load = np.zeros(n2, int)
            for x in rng.permutation(r):
                took = 0
                for b in rng.permutation(n2):
                    if x < n2 and b == x:
                        continue
                    if load[b] < cap:
                        load[b] += 1; took += 1
                        if took == g:
                            break
                while took < g:  # no slot under the cap
                    forced += 1
                    b = int(rng.integers(n2)); load[b] += 1; took += 1
            tot = load + g + min(d, n3)
            worst = max(worst, int(tot.max())); over += tot.max() > 8
        print(f"| {g} | {d} | {r} | {cap} | {worst} | {over/t:.3f} | {forced} |")
