#!/usr/bin/env python3
"""R35 — the best controller shape with each delivered-rate estimator edge
has (budget_sim.Params.est), against the ideal and the no-signal fallback."""
import budget_sim as b

CASES = [(300_000, 4), (300_000, 6), (250_000, 4), (250_000, 6)]
BEST = dict(md_above=0.2, lift_force=1e9, cut_from="delivered", deliv_frac=0.9,
            fast_after=0.25, fast_div=2.0, ai_target="delivered")
ROWS = [
    ("ideal (bytes leaving the FIFO)", dict(BEST, est="ideal")),
    ("(2) proved: leviculum bytes_delivered, kept leg", dict(BEST, est="proved")),
    ("(1) verdict: EgressWindow.capacity_bps", dict(BEST, est="verdict")),
    ("(3) slope of the send-clock reading", dict(BEST, est="slope", cut_from="slope",
                                                 ai_target="slope", deliv_frac=0.95,
                                                 fast_div=10.0, md_factor=0.85)),
    ("fallback: no forced lift, MD at 200, x1.1 probe after 250 ms",
     dict(md_above=0.2, lift_force=1e9, fast_after=0.25, fast_div=10.0)),
    ("as built 45.3.1", dict()),
]
if __name__ == "__main__":
    for name, kw in ROWS:
        print(name)
        for cap, n in CASES:
            r = b.run(b.Params(**kw), cap, n)
            print(f"  {cap//1000}/N{n}: heard {r['heard']:.2f} goodput {r['goodput']:.2f} "
                  f"late {r['late']:.3f} (onset {r['late_onset']:.3f}) lift {r['lift_s']:.2f} s "
                  f"rate {r['rate_mean']/1000:.0f}+-{r['rate_sd']/1000:.0f}k")
