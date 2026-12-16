#!/usr/bin/env python3
"""End-to-end cover rate for an anonymous node (CC 5.4.6 item 8): relay load at
fractions of the ceiling. Pure arithmetic over edge's constants; no randomness.

Edge constants (src/mesh/shape/mod.rs, src/onion/carriage.rs at next/47.5):
  cell S = 1,400 B; rho = 0.5; class budgets B (cell bytes/s): home 2,800,
  phone-wifi 1,400, phone-cellular 350, server 7,000; one onion packet
  (15,296 B + 'CONP') = 11 cells.

Model:
  ceiling P_c  = rho * B_c / (11 * S)        packets/s on the guard link's real share
  cover rate r = f * P_c                      (Poisson; a real packet takes a slot, so r
                                               is also the node's whole onion send rate)
  crossings    = 3 per packet                 (guard, hop 2, exit)
  relay supply C = L * rho * (B_link / S) / 11 crossings/s: a crossing takes 11 real
               cells in and 11 out; L = links whose real share the tier may use.
               L = 4 at home class gives 0.364, CC's 0.37.
  utilisation u = k * 3 * r / C               k = anonymous nodes per relay
  f_max(H)   = min(1, H * C / (3 * k * P_c))  largest fraction leaving (1 - H) of the
                                               relay's tier share for its own real rows
  wait       = 1 / r                           mean wait for the next slot (Poisson)

Usage: python3 cover_rate.py
"""

S = 1400
RHO = 0.5
CELLS = 11
ANON = {"home": 2800, "phone-wifi": 1400, "phone-cellular": 350}
RELAY = {"home relay (L=4, home links)": 4 * RHO * (2800 / S) / CELLS,
         "server relay (L=4, server links)": 4 * RHO * (7000 / S) / CELLS}
RATIOS = [0.3, 1, 3, 10]
FRACTIONS = [1, 1 / 2, 1 / 4, 1 / 8]
H = 0.5


def ceiling(b):
    return RHO * b / (CELLS * S)


def main():
    print("Ceilings: " + ", ".join(f"{c} 1 packet / {1 / ceiling(b):.0f} s" for c, b in ANON.items()))
    print("Relay supply: " + ", ".join(f"{n} {c:.3f} crossings/s" for n, c in RELAY.items()))
    print()
    for rname, c in RELAY.items():
        print(f"#### Relays: {rname}, supply {c:.3f} crossings/s, headroom kept for real rows = {1 - H:.0%}")
        print()
        print("| anonymous class | k (anon : relay) | " + " | ".join(f"u at f={f:g}" for f in FRACTIONS) + f" | f_max (H={H:g}) |")
        print("|---|---|" + "---|" * (len(FRACTIONS) + 1))
        for cname, b in ANON.items():
            p = ceiling(b)
            for k in RATIOS:
                us = [k * 3 * f * p / c for f in FRACTIONS]
                fmax = min(1.0, H * c / (3 * k * p))
                print(f"| {cname} | {k:g}:1 | " + " | ".join(f"{u:.2f}" for u in us) + f" | {fmax:.2f} |")
        print()
    print("#### Mean wait for a real packet's slot, 1/r (s)")
    print()
    print("| class | " + " | ".join(f"f={f:g}" for f in FRACTIONS) + " |")
    print("|---|" + "---|" * len(FRACTIONS))
    for cname, b in ANON.items():
        p = ceiling(b)
        print(f"| {cname} | " + " | ".join(f"{1 / (f * p):.0f}" for f in FRACTIONS) + " |")


if __name__ == "__main__":
    main()
