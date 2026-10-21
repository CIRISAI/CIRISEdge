#!/usr/bin/env python3
"""MODELLED (not measured): anonymity-set growth vs adoption for the three opt-ins,
timing-correlation and long-term intersection (statistical disclosure) bounds.
Standard results: Danezis/Serjantov statistical disclosure, Kesdogan hitting-set,
Loopix-style Poisson mix analysis. Parameters are stated; change them in-place."""
import math

def anon_set_publisher(N, f_shape, region_frac, k_regions):
    """GPA tries to tell WHICH node published. Without shaping, the publisher's
    emission is visible as a burst: anonymity set = 1. With shaping (uniform Poisson
    envelopes), the publisher is hidden among the SHAPED nodes whose timers could
    have fired: anonymity set = shaped nodes (regionally, if the observer can localise
    the first hop)."""
    shaped = N * f_shape
    regional = shaped * region_frac  # if the GPA sees the ingress region
    return shaped, regional

def intersection_rounds(anon_set, sender_rate_per_round, background_rate):
    """Statistical disclosure (Danezis 2003): rounds t needed to identify a sender's
    recipients grows ~ (anon_set / rate_ratio)^2 under repeated communication with a
    fixed peer. We report the number of OBSERVATION ROUNDS after which the attack
    succeeds with high confidence, for a sender that talks to a fixed peer every
    round. Below this the set resists; above it, long-term intersection wins."""
    # Danezis: t ≈ (N/b)^2 * (something) ... simplified: t ~ (anon_set)^2 / (m) where m
    # messages per round from the target. Use t = anon_set^2 / max(m,1) as the order estimate.
    m = max(sender_rate_per_round, 1e-9)
    return anon_set**2 / m

def timing_correlation_breaks(lambda_cover, link_latency_jitter_s, hop_count):
    """Loopix result (Piotrowska 2017): per-hop Poisson delay with mean mu=1/lambda_mix
    and cover rate lambda_c gives an unlinkability that grows with lambda_c*mu; a GPA
    correlating entry/exit timing is defeated when the expected number of other
    messages inside the mixing window >> 1. We return the expected 'crowd' per hop."""
    return lambda_cover * link_latency_jitter_s * hop_count

def report():
    print("MODEL A: anonymity set vs shaping adoption (publisher identity), regions=20, GPA localises ingress region")
    for N in (10**3, 10**4, 10**5):
        for f in (0.05, 0.2, 0.5, 0.8, 1.0):
            s, r = anon_set_publisher(N, f, 1/20, 20)
            # intersection: target publishes once per day in 10 observation epochs/day
            t = intersection_rounds(r, 1.0, 0)
            print(f"  N={N:>6} f_shape={f:>4}: anon_set_global={s:>8.0f} regional={r:>7.1f} "
                  f"intersection_breaks_after~{t:>10.0f} publication-epochs ({t/10:>8.1f} days at 10 epochs/day)")
    print()
    print("MODEL B: relays needed for option (3) to hide WHO USES onion routing")
    print("  A node using (3) emits sealed frames to a relay; without (1) the GPA sees the")
    print("  burst and that it goes to a known relay => the set of (3)-users is the set of")
    print("  nodes that talk to relays. With (1) on, (3) traffic is inside uniform envelopes;")
    print("  the user is hidden among all shaped nodes. Relays: each hop needs >=2 concurrent")
    print("  flows to mix; with R relays and U users each sending at rate u envelopes/s,")
    print("  crowd per relay per mixing window w: U*u*w/R.")
    for R in (3, 10, 30, 100):
        for U in (10, 100, 1000):
            crowd = U * 0.5 * 2.0 / R  # u=0.5 env/s, w=2 s per-hop Poisson delay
            print(f"  relays={R:>3} users={U:>5}: crowd/relay/window={crowd:>7.1f} ({'OK' if crowd>=5 else 'thin'})")
    print()
    print("MODEL C: partial shaping. A shaped node is DISTINGUISHABLE from an unshaped one")
    print("  (constant 1400B Poisson stream vs bursty variable frames): the GPA learns the")
    print("  set S of shaped nodes exactly. Within S, traffic is indistinguishable. So partial")
    print("  shaping does not leak content/recipients but publishes membership in S. A shaped")
    print("  node talking to an UNSHAPED peer: the peer's replies are bursty and timed to the")
    print("  shaped node's real envelopes => the pair's communication is exposed again.")
    print("  Composition: (2) without (1): relays are visible and so are their clients.")
    print("  (3) without (1): the onion client's bursts identify it as a (3) user; the path")
    print("  is hidden but the fact of use is not. Minimum sensible bundle: (1) on both ends")
    print("  of any link that should be private; (2)+(3) only add value on top of (1).")
    print()
    print("MODEL D: counting adopters. (1) and (2) are observable classes to any node (and")
    print("  therefore to a GPA): a shaped peer is recognisable by its envelope stream, a relay")
    print("  by relayed load. So a node CAN estimate |S| and |R| in its region by observation,")
    print("  and so can the GPA. (3) is NOT countable by observation once (1) is on (that is")
    print("  the point). A declared-participation row would publish exactly what (3) hides.")
    print("  Privacy-preserving count: a k-anonymous, coarse-region aggregate (counts rounded")
    print("  to buckets, published only when >=k participants) via the existing community/")
    print("  family planes; or a PIR/secure-aggregation protocol (out of scope). The user-")
    print("  visible number should be |S_region| (observable, honest) not |(3)_region|.")

report()
