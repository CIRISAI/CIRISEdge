#!/usr/bin/env python3
"""S5 ENVELOPE arithmetic (exact, no sampling): bytes per packet per layer for
P1-P4, and P4's chain under loss, for spans 2..10 and 1 or 2 links a packet.

Chain shape (FSD/CALLS_SOTA.md 4.3): a span of N packets; packet 1 is the
anchor (it carries the publisher's signature over the head of the chain);
each packet carries the hash of the next L packets. A packet verifies iff it
arrived and a chain of ARRIVED packets links it to the anchor with steps of
1..L. A relay never forwards an unverified packet.

Loss protection (A3) is RED: each 20 ms chunk rides its own packet and,
redundantly, the next one; a chunk is delivered iff one of the two packets
that carry it arrives AND verifies. (The redundant copy of the last chunk of
a span rides the next span's anchor.)

Loss is independent per packet at p. Everything is enumerated exactly over
the 2^N (span) or 2^(N+1) (span + next anchor) arrival patterns.
"""
import itertools

HDR_TODAY = 52     # stream id 32, epoch 8, seq 8, codec+layer 4
SIG = 72           # source timestamp + Ed25519 signature
E2E = 16           # end-to-end seal tag
HOP = 16           # the older hop seal
E1 = 25            # the post-quantum link seal
TOKEN = 53         # Reticulum link token
FRAMING = 24       # Reticulum header and framing
P1_HDR = 7         # 2-byte handle + 1-byte epoch tag + 4-byte sequence (saves ~45; FSD says ~42)
LINK = 16          # one chain link


def layers(p1, p2, p3, p4_links, span, payload, red):
    hdr = P1_HDR if p1 else HDR_TODAY
    tok = 0 if p2 else TOKEN
    hop = 0 if p3 else HOP
    if p4_links:
        auth = p4_links * LINK + SIG / span          # anchor's signature amortised over the span
    else:
        auth = SIG
    body = payload * (2 if red else 1)
    return hdr + auth + E2E + hop + E1 + tok + FRAMING + body


def verified(arrived, L):
    """arrived: tuple of booleans, index 0 = the anchor. Returns the set of
    indices that verify."""
    ok = set()
    if not arrived[0]:
        return ok
    ok.add(0)
    for i in range(1, len(arrived)):
        if arrived[i] and any((i - d) in ok for d in range(1, L + 1)):
            ok.add(i)
    return ok


def chain_delivery(span, L, p, red):
    """Expected fraction of the span's chunks delivered and verified."""
    tot = 0.0
    n = span + 1      # this span plus the next span's anchor (carries the last chunk's copy)
    for pat in itertools.product([True, False], repeat=n):
        pr = 1.0
        for a in pat:
            pr *= (1 - p) if a else p
        cur = verified(pat[:span], L)
        nxt_anchor = pat[span]    # the next anchor verifies alone (it is signed)
        got = 0
        for c in range(span):
            own = c in cur
            if red:
                carrier = (c + 1) in cur if c + 1 < span else nxt_anchor
                got += 1 if (own or carrier) else 0
            else:
                got += 1 if own else 0
        tot += pr * got / span
    return tot


def per_chunk_sig_delivery(p, red):
    return 1 - p * p if red else 1 - p


def kbps(bytes_per_packet, framing_ms=20):
    return bytes_per_packet * 8 / framing_ms


def main():
    p = 0.05
    print("S5.1 bytes per 20 ms audio packet, payload 60 B (24 kbit/s Opus)")
    for name, args in (("today", (False, False, False, 0)), ("P1", (True, False, False, 0)),
                       ("P1+P2", (True, True, False, 0)), ("P1-P3", (True, True, True, 0))):
        for red in (False, True):
            b = layers(*args, span=1, payload=60, red=red)
            print(f"  {name:6s} red={int(red)}: {b:6.1f} B  {kbps(b):5.1f} kbit/s")
    print()
    print("S5.2 P1-P3 + P4 (span N, L links): bytes, kbit/s, verified chunk delivery at 5 % loss")
    print("  per-chunk signature, no P4: delivery %.4f (no RED), %.4f (RED)" %
          (per_chunk_sig_delivery(p, False), per_chunk_sig_delivery(p, True)))
    for payload in (40, 60, 80):
        print(f"  payload {payload} B:")
        for L in (1, 2):
            for span in range(2, 11):
                row = []
                for red in (False, True):
                    b = layers(True, True, True, L, span, payload, red)
                    d = chain_delivery(span, L, p, red)
                    row.append(f"red={int(red)} {b:6.1f} B {kbps(b):5.1f} kb/s del {d:.4f}"
                               f" {'A3' if d >= 0.98 else '  '} {'A4' if kbps(b) <= 64 else '  '}")
                print(f"    L={L} N={span:2d}: " + " | ".join(row))
    print()
    print("S5.3 what meets A3 (>= 0.98 at 5 %) and A4 (<= 64 kbit/s) together, P1-P3 + RED:")
    for payload in (40, 60, 80):
        sig_b = layers(True, True, True, 0, 1, payload, True)
        hits = []
        for L in (1, 2):
            for span in range(2, 11):
                b = layers(True, True, True, L, span, payload, True)
                d = chain_delivery(span, L, p, True)
                if d >= 0.98 and kbps(b) <= 64:
                    hits.append((L, span, round(b, 1), round(d, 4)))
        print(f"  payload {payload}: per-chunk sig + RED {sig_b:.1f} B {kbps(sig_b):.1f} kb/s "
              f"({'A4' if kbps(sig_b) <= 64 else 'misses A4'}); P4 shapes meeting both: {hits or 'none'}")


if __name__ == "__main__":
    main()


# ---------------------------------------------------------------- S5.4 the wider search
# Authentication schemes:
#   sig      a signature on every chunk (today, minus P1-P3)
#   chainL   P4: anchor first, L links a packet (as above)
#   list2    the anchor carries the hashes of the whole span and is sent twice
#            (a hash list: one lost packet costs only itself; the span is lost
#            only if both anchors are lost); the publisher holds the span
# Redundancy: none | red (a full copy in the next packet) | lbrr (a half-rate
# copy in the next packet, Opus in-band FEC style)
# Framing 20 or 40 ms; A4 is stated at 20 ms, so a 40 ms row restates it.

def list2_delivery(span, p, red):
    q_anchor = 1 - p * p          # at least one of the two anchors arrives
    per = 1 - p * p if red else 1 - p
    return q_anchor * per


def bytes_for(auth, span, L, payload, redmode):
    base = P1_HDR + E2E + E1 + FRAMING          # P1-P3
    body = payload + {"none": 0, "red": payload, "lbrr": payload // 2}[redmode]
    if auth == "sig":
        a = SIG
    elif auth == "chain":
        a = L * LINK + SIG / span
    else:
        a = 2 * (SIG + LINK * span) / span
    return base + a + body


def search():
    p = 0.05
    print()
    print("S5.4 every shape that meets A3 (>= 0.98 at 5 % loss) and the 64 kbit/s budget")
    for framing, payload in ((20, 60), (20, 40), (40, 120), (40, 80)):
        hits = []
        for auth in ("sig", "chain", "list2"):
            for redmode in ("none", "red", "lbrr"):
                for L in ((1, 2) if auth == "chain" else (0,)):
                    for span in ((1,) if auth == "sig" else range(2, 11)):
                        b = bytes_for(auth, span, L, payload, redmode)
                        red = redmode != "none"
                        if auth == "sig":
                            d = 1 - p * p if red else 1 - p
                        elif auth == "chain":
                            d = chain_delivery(span, L, p, red)
                        else:
                            d = list2_delivery(span, p, red)
                        kb = b * 8 / framing
                        hold = framing * (span - 1) if auth == "list2" else (framing if auth == "chain" else 0)
                        if d >= 0.98 and kb <= 64:
                            hits.append(f"{auth}{L if L else ''} N={span} {redmode} {b:.0f} B {kb:.1f} kb/s "
                                        f"del {d:.4f} hold {hold} ms")
        print(f"  {framing} ms, payload {payload} B: " + ("; ".join(hits) if hits else "none"))


if __name__ == "__main__":
    search()


# ================================================================ S5.5 the framing sweep (CC's fixed layers)
# CC 5.3.3 as ruled 2026-11-29: the 52 B chunk header is fixed (no P1), one
# chunk per link payload, the 72 B trailer (source timestamp + signature) on
# every chunk, verified by every relay, and the frame's PLAINTEXT within the
# link's channel limit less 156 B (244 B at MTU 500). The end-to-end tag (16)
# is inside that plaintext. On the wire the link adds E1 (25) and framing
# (24), plus the transport token (53) and the old hop seal (16) unless P2/P3.
#
# Assumptions (stated, not measured): voice payload bitrate 16 kbit/s (12 and
# 24 shown); per-hop one-way network latency 50 ms; per-hop repair = one
# link-level retransmit costing one hop RTT (100 ms); DRED adds 24 B a chunk
# and recovers any lost chunk from any later chunk within 1 s; the decoder
# holds a chunk for as long as its recovery needs (the look-back).

PT_LIMIT = 244
LINK_P23 = 25 + 24
LINK_TODAY = 25 + 24 + 53 + 16
HDR = 52
TRL = 72
TAG = 16
HOP_MS = 50
RTT_MS = 100

# redundancy: (name, carriers as distances, extra payload bytes as a function of the payload)
REDS = [
    ("none",      (),            lambda pl, fr: 0),
    ("RED d1",    (1,),          lambda pl, fr: pl),
    ("RED d1+d2", (1, 2),        lambda pl, fr: 2 * pl),
    ("LBRR d1",   (1,),          lambda pl, fr: pl // 2),
    ("DRED",      tuple(range(1, 51)), lambda pl, fr: 24),
]


def gilbert(p_loss, burst):
    """good->bad q, bad->bad r with mean burst `burst` and stationary loss p_loss."""
    r = 1 - 1 / burst
    q = (1 - r) * p_loss / (1 - p_loss)
    return q, r


def p_all_lost(offsets, model):
    """P(every packet at these offsets (sorted, from 0) is lost)."""
    if model[0] == "iid":
        p = model[1]
        return p ** len(offsets)
    _, q, r = model
    pl = q / (q + 1 - r)                      # stationary
    # Markov chain over packet indices 0..max; track P(state, all needed lost so far)
    need = set(offsets)
    good, bad = 1 - pl, pl
    if 0 in need:
        good = 0.0
    for i in range(1, max(offsets) + 1):
        g2 = good * (1 - q) + bad * (1 - r)
        b2 = good * q + bad * r
        good, bad = g2, b2
        if i in need:
            good = 0.0
    return good + bad


def compose(model, hops, repair):
    """the per-packet end-to-end loss model over `hops` hops (bursty hops are
    approximated by a Gilbert chain with the composed mean loss and the same
    mean burst; repair turns each hop's loss p into p^2)."""
    if model[0] == "iid":
        p = model[1]
        ph = p * p if repair else p
        return ("iid", 1 - (1 - ph) ** hops)
    _, p, burst = model
    ph = p * p if repair else p             # a retransmit after a hop RTT escapes a short burst only partly:
    if repair:                              # in a burst of mean 3 the retry is lost with prob r
        q, r = gilbert(p, burst)
        ph = p * r
    pe = 1 - (1 - ph) ** hops
    q, r = gilbert(pe, burst)
    return ("ge", q, r)


def delivery(carriers, frame_ms, model, deadline_ms, hops, repair):
    """fraction of chunks heard within the deadline: own packet, or a carrier
    at distance d (arriving d frames later) within the deadline."""
    base = frame_ms + hops * HOP_MS + (hops * RTT_MS if repair else 0)
    offs = [0] + [d for d in carriers if base + d * frame_ms <= deadline_ms]
    if base > deadline_ms:
        return 0.0
    return 1 - p_all_lost(sorted(offs), model)


def lookback(carriers, frame_ms, deadline_ms, hops, repair):
    base = frame_ms + hops * HOP_MS + (hops * RTT_MS if repair else 0)
    usable = [d for d in carriers if base + d * frame_ms <= deadline_ms]
    return (max(usable) if usable else 0) * frame_ms


def sweep(rate_kbps=16):
    rows = []
    for fr in (20, 30, 40, 60):
        pl = rate_kbps * fr // 8
        for name, car, extra in REDS:
            for place in (("in-chunk", "own-chunk") if name != "none" else ("-",)):
                ex = extra(pl, fr)
                if place == "own-chunk" and name == "DRED":
                    continue
                if place == "own-chunk":
                    copies = len(car) if name != "LBRR d1" else 1
                    pt_main = HDR + TAG + pl + TRL
                    pt_red = HDR + TAG + (ex // max(1, copies)) + TRL
                    pts = [pt_main] + [pt_red] * copies
                else:
                    pts = [HDR + TAG + pl + ex + TRL]
                fits = all(x <= PT_LIMIT for x in pts)
                wire23 = sum(x + LINK_P23 for x in pts)
                wiret = sum(x + LINK_TODAY for x in pts)
                cells = []
                for model in (("iid", 0.05), ("ge", 0.05, 3)):
                    for dl in (400, 200):
                        mdl = model if model[0] == "iid" else ("ge",) + gilbert(0.05, 3)
                        d1 = delivery(car, fr, mdl, dl, 1, False)
                        d2 = delivery(car, fr, compose(model, 2, False), dl, 2, False)
                        d2r = delivery(car, fr, compose(model, 2, True), dl, 2, True)
                        cells.append((d1, d2, d2r))
                lb = lookback(car, fr, 400, 1, False)
                rows.append(dict(fr=fr, red=name, place=place, pl=pl, ex=ex, pts=pts, fits=fits,
                                 kb23=wire23 * 8 / fr, kbt=wiret * 8 / fr, cells=cells,
                                 delay=fr - 20 + lb, oneway=fr + lb + HOP_MS))
    return rows


def table(rate_kbps=16):
    rows = sweep(rate_kbps)
    print(f"\nS5.5 framing sweep, {rate_kbps} kbit/s voice, every chunk signed (CC 5.3.3), relay verifies every chunk")
    print("| framing | redundancy | placement | plaintext per chunk (hdr+tag+payload+red+trailer) | fits 244 | wire kbit/s P2+P3 / today "
          "| 1 hop iid 400/200 | 1 hop burst 400/200 | 2 hops iid 400 (no repair / repair) | 2 hops burst 400 (no repair / repair) "
          "| added delay vs 20 ms | one-way est. |")
    print("|" + "---|" * 12)
    for r in rows:
        (i4, i2, b4, b2) = r["cells"]
        pt = " + ".join(str(x) for x in r["pts"])
        print(f"| {r['fr']} | {r['red']} | {r['place']} | {pt} (52+16+{r['pl']}+{r['ex']}+72) | "
              f"{'yes' if r['fits'] else '**no**'} | {r['kb23']:.1f} / {r['kbt']:.1f} | "
              f"{i4[0]:.4f} / {i2[0]:.4f} | {b4[0]:.4f} / {b2[0]:.4f} | {i4[1]:.4f} / {i4[2]:.4f} | "
              f"{b4[1]:.4f} / {b4[2]:.4f} | {r['delay']} ms | {r['oneway']} ms |")


if __name__ == "__main__":
    for rate in (16, 12, 24):
        table(rate)


# ================================================================ S5.6 the sweep with P1 as a link encoding
# Compact form on a link whose ends hold the binding: a form byte (length must
# not select a layout), a 1-byte derived handle, 1 byte = epoch parity (1 bit)
# + the low 7 bits of chunk_seq: 3 B in place of 52. K = 7 is the smallest
# that keeps the rebuild exact at 40 ms framing with a 2 s staleness guard and
# 200 ms of reordering: 2^(K-1) = 64 > 50 + 5 frames (Envelope.tla's rule).
HDR_COMPACT = 3


def k_needed(frame_ms, stale_ms=2000, reorder_ms=200):
    need = stale_ms // frame_ms + reorder_ms // frame_ms + 1
    k = 1
    while 2 ** (k - 1) <= need:
        k += 1
    return k


def best_compact(frame_ms, hdr=HDR_COMPACT):
    rows = []
    for rate in (12, 16, 20, 24, 32):
        pl = rate * frame_ms // 8
        for name, extra in (("none", 0), ("LBRR d1", pl // 2), ("RED d1", pl), ("DRED", 24)):
            pt = hdr + TAG + pl + extra + TRL
            if pt <= PT_LIMIT:
                rows.append((rate, name, pt, (pt + LINK_P23) * 8 / frame_ms, (pt + LINK_TODAY) * 8 / frame_ms))
    return rows


def compact_table():
    print("\nS5.6 with the compact link encoding (3 B header on the link), every chunk signed")
    print("| framing | K bits needed | voice kbit/s | redundancy | plaintext | wire kbit/s P2+P3 / today | A4 (<=64, P2+P3) |")
    print("|---|---|---|---|---|---|---|")
    for fr in (20, 30, 40, 60):
        for rate, name, pt, k23, kt in best_compact(fr):
            if name in ("LBRR d1", "DRED", "RED d1"):
                print(f"| {fr} | {k_needed(fr)} | {rate} | {name} | {pt} B | {k23:.1f} / {kt:.1f} | {'yes' if k23 <= 64 else 'no'} |")


if __name__ == "__main__":
    compact_table()
