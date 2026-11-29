#!/usr/bin/env python3
"""R35b — the child's received-rate report as the delivered signal, on the
calibrated room (budget_sim room=True, other_bps from the field), against the
as-built 45.3.1 budget; and one over-reporting liar among two direct children."""
import budget_sim as b

CASES = [(300_000, 4), (300_000, 6), (250_000, 4), (250_000, 6)]
OTHER = {4: 60_000, 6: 100_000}          # calibrated: field heard within 0.05
SHAPE = dict(md_above=0.2, lift_force=1e9, cut_from="delivered", deliv_frac=0.9,
             fast_after=0.25, fast_div=2.0, ai_target="delivered", ai_cap=1.2)


SEEDS = range(6)


def row(name, kw, room=True, cases=CASES):
    """Mean over SEEDS of heard / goodput / late; the worst lift and lifted-phase share."""
    cells = []
    for cap, n in cases:
        rs = [b.run(b.Params(room=room, other_bps=OTHER[n], **kw), cap, n, seed=s) for s in SEEDS]
        m = lambda k: sum(r[k] for r in rs) / len(rs)
        worst_lift = max((r["lift_s"] if r["lift_s"] is not None else 99) for r in rs)
        worst_L = min(r["lift_heard"] for r in rs)
        cells.append(f"{n}/{cap//1000}: {m('heard'):.2f} g{m('goodput'):.2f} "
                     f"late{m('late'):.3f} lift<={worst_lift:.2f} L>={worst_L:.3f}")
    print(f"{name:44s} | " + " | ".join(cells), flush=True)


if __name__ == "__main__":
    print("calibrated room (heard / goodput / late / lift s / lifted-phase heard)")
    row("as built 45.3.1", {})
    row("fallback (no forced lift, MD@200, x1.5 probe)", dict(md_above=0.2, lift_force=1e9,
                                                             fast_after=0.25, fast_div=2.0))
    row("ideal delivered", dict(SHAPE, est="ideal"))
    for every in (1.0, 0.25):
        row(f"child report, kept, every {every}s", dict(SHAPE, est="child", agg="kept",
                                                         report_every=every))
    print("two direct children, one LIAR over-reports (copies=2, no room dynamics)")
    for agg in ("max", "min", "loweronly", "kept"):
        for every in (1.0, 0.25):
            for liar in (False, True):
                row(f"{agg} every {every}s liar={liar}",
                    dict(SHAPE, est="child", agg=agg, report_every=every, liar=liar, copies=2),
                    room=False)
