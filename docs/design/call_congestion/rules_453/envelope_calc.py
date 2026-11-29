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
