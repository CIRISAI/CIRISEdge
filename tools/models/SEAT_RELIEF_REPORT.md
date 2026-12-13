# Seat relief to referral-only: model and limits

Edge v47.4.1 (4060272a), 2026-12-13. Issues #1108 and #935. Tables come from
`python3 -I tools/models/seat_relief.py`: closed-form, plus a seeded
discrete-event simulation (N = 10,000, 48 h; about 6 s and 33 MB). Proxy-load
ratios are per eligible node, so they hold at any N for the same population mix.

## Parameters

| Parameter | Value | Source |
|---|---|---|
| shaped links per node; referrals per refusal | 8; 3 | CC 5.4.3; `shape/book.rs`, `shape/mod.rs` |
| homing links a node holds (k) | 2, taken from its own 8, leaving 6 to serve | #935 k=2; inference |
| round; handshake timeout | 30 s; 15 s | `replicate.rs readvertise_ms`; `peer.rs` |
| seat class rate, real share | 33,000 B/s, rho 0.5 | `shape/mod.rs` |
| homes+servers / phones; anonymous | 30% / 70%; 5% | assumption |
| home MTBF / MTTR | 7 d / 2 h | assumption |
| phone eligible (charging, unmetered) | 8 h on, 16 h off | CC rule; durations are an assumption |
| self-report age at the referrer | 600 s | assumption (swept in F) |
| federation rows/node; size; writes/node/day | 12; 4 KB; 4 | assumption |
| rows fetched/node/h; rows held/node; Zipf s | 30; 2,000; 1.0 | assumption (global Zipf is pessimistic) |
| referral answer cost; size | 2 ms; 28.5 KB | assumption, built from link + E1 seal + Hello verify + encoding 3 cached entries |
| seat | 8 cores, 1 Gb/s | assumption |
| MayReceive question | 10 us | assumption |
| holder permanent loss | home 0.5/yr, phone 1/yr | assumption |

Walk designs. **W0** is a sideways random walk. **W1** is a directed walk: ask the
row's author node, then up to 3 custodians ranked by H(row‖peer) over the standing
home/server set. **W2** is a holder referral: the seat answers a Want with up to 3
holders taken from its holding claims (CC 6.1.5.1), the way a root DNS server
answers. W1 and W2 are proposals, not CC text.

## (a) Proxy pull walk

The random walk does not scale. Request-weighted find rate within A asks:

| N | served at proxy | A=3 | A=6 | A=30 | A=6, s=0.8 |
|---|---|---|---|---|---|
| 1k | 78.1% | 83.3% | 86.4% | 95.5% | 82.5% |
| 100k | 51.2% | 55.0% | 57.4% | 65.8% | 25.6% |
| 1M | 43.3% | 46.6% | 48.7% | 55.9% | 13.7% |

A random walk finds rare rows with probability about A·k/N. No bound on depth or
fan-out rescues the tail. The directed walk is independent of N:

| custodians k | W1 find | W1 asks/miss | W2 find | W2 asks incl. seat |
|---|---|---|---|---|
| 2 | 99.991% | 1.48 | 99.981% | 2.01 |
| 3 | 99.99990% | 1.48 | 99.9997% | 2.01 |

Under the bound below, with k=3, W1 reaches 99.9999% of requests at every N. Sideways
asks per request run 0.32 (1k) to 0.84 (1M). About 1e-6 of requests reach the seat.

The seat choice from #935 does not change the find rate if every seat holds every
row. It spreads the pull-ups 1/S per seat, and the ordered fallback adds one ask. The
ceiling section shows when seats cannot hold every row; then W1 has to carry the miss.

W1 has two requirements. The proxy needs the standing home/server id set to rank
custodians (32 B × 0.3N ≈ 9.6 MB at 1M). It also needs the author's route row; a miss
on the route row walks the same way, one level deeper.

## (b) Revocation freshness

Mean rounds (30 s each) until the asker holds the newest snapshot. The parenthesis is
P(still stale after 10 rounds).

| withholding f | 1 sticky source | 1 rotating | 2 rotating peers | peer + seat |
|---|---|---|---|---|
| 0 | 1.64 | 1.64 | 1.27 | 1.01 |
| 10% | never, for 10% of askers | 1.77 | 1.34 | 1.01 |
| 30% | never, for 30% | 2.14 (3e-5) | 1.53 | 1.01 |
| 50% | never, for 50% | 2.77 (2.3e-3) | 1.88 (5e-6) | 1.01 (~0) |

- A sticky single source hides the newest snapshot for ever.
- Sybils: under round-robin order, f_eff equals the Sybil share. Under free-slot
  ranking, Sybils that report every slot free take the referral list: 1% Sybils give
  f_eff 87% (8.7 rounds), and 5% give 97% (37 rounds).
- Seat cost of the "one source a seat" rule: N/T_check head asks, each 1.5 ms with
  link setup. At 1M nodes that is 3,333/s (5 cores) at a 300 s check, 278/s
  (0.42 core) at 1 h, and 12/s at 24 h, divided across the seats.

The two-source rule is cheap.

## (c) First boot, zero peers

Simulated stranger with only the seats' routes: up to 3 seat asks, 3 referrals dialled
in parallel, and full peers refer onward to depth 2.

| homes | phone eligible | e | slot util | boot fail | mean / p99 | dials | links unmet |
|---|---|---|---|---|---|---|---|
| 30% | 33% | 0.50 | 0.66 | 0 of 1,260 | 4.0 s / 4 s | 4.0 | 0% |
| 10% | 33% | 0.38 | 0.88 | 0 of 1,260 | 4.0 / 4 | 4.0 | 0.02% |
| 5% | 20% | 0.23 | 1.47 | 0.32% | 4.3 / 12 | 4.5 | 33% |
| 0% | 20% | 0.19 | 1.75 | 0.56% | 4.6 / 14 | 5.0 | 46% |

Analytic check, base mix, 30% of referred peers dead: P(fail) 2e-5, mean 4.5 s.

Boot rarely fails, even when phones are ineligible, because full peers refer onward.
But once e < 1/3, a stranger who gets a slot takes it from someone else. The failure
then shows up as unmet homing links, not as a failed boot.

## (d) Seat at 100% referral

- Proxy load (round-robin, base mix): 3.92 clients mean, p99 6, max 6 of 6 serve
  slots. That is 147 row asks/h, about 3% of the home-class real budget on those
  links. Free-slot ranking gives the same occupancy but 50% more re-homes (2.36 vs
  1.57 per node per day).
- Seat referral demand: 0.013 per node per day when peers refer re-homes, 1.48 when
  only the seat refers (both include first boots at 1 per 90 days).
- Referral answer: 500/s per core, 4,000/s per seat. The NIC bound is 4,385/s.
- Today's full session per attributed device costs 69 us/s at 1k and 531 us/s at 1M.
  That is 531 cores at 1M, and it grows with N² because of the fresh-row fan-out.
  Referral-only costs 0.034 us/s per device, 2,000× to 15,000× less.
- Reach without seat bodies: 99.9999% of requests (W1, k=3).

## (e) Durability with zero seat custody

| k | loss/yr per row, homes, 1 d repair | homes, 7 d repair | unreachable, homes | unreachable, phones |
|---|---|---|---|---|
| 2 | 1.4e-3 | 9.3e-3 | 1.4e-4 | 0.44 |
| 3 | 5.6e-6 | 2.7e-4 | 1.6e-6 | 0.30 |
| 4 | 3.1e-8 | 1.0e-5 | 1.9e-8 | 0.20 |
| 5 | 2.1e-10 | 4.8e-7 | 2.3e-10 | 0.13 |

Rows lost per year across the 12M rows at 1M nodes: 67 at k=3, 0.37 at k=4.

Target "under one row a year at 1M": **k=4 home/server custodians with 1-day repair,
or k=6 with 7-day repair.** Phones cannot be custodians. Correlated loss (one owner,
one ISP) is not modelled, so custodians should span owners.

## (f) Referral freshness

| report age bound | dead on arrival | full on arrival | all 3 bad |
|---|---|---|---|
| 60 s | 0.10% | 0.06% | 4e-9 |
| 600 s | 0.53% (sim 0.87%) | 0.61% (sim) | 1.5e-6 |
| 1 h | 2.9% | 3.7% | 2.7e-4 |
| 4 h | 10.4% | 14.7% | 0.01 |

## Ceiling (referral-only)

Largest N, by binding term:

| seats | referrals, peers refer | referrals, seat-only | 10%-of-N launch hour | 2-source revocation at 1 h | seat-to-seat ingest (full replicas) |
|---|---|---|---|---|---|
| 1 | 25.8G | 233M | 120M | **19.2M** | 659M (NIC) |
| 3 | 77G | 699M | 360M | 58M | **174k** |
| 9 | 232G | 2.1G | 1.1G | 173M | **696k** |

What binds:

1. **Seat-to-seat ingest**, if seats remain full replicas: every row written anywhere
   must cross the 16.5 KB/s real seat class.
2. Without full replicas, **two-source revocation** binds (19M per seat at 1 h checks).
3. Then the **launch flood** (first contact under a flood is not promised).
4. An N-free bound: **slot supply needs e ≥ 1/3.** No seat count changes it.

## Proposed rule text inputs

1. **Walk bound.** A proxy that misses asks the row's author, then up to 3 custodians
   ranked H(row‖peer) over standing homes/servers, then one seat. That is depth ≤ 2,
   fan-out ≤ 3, and ≤ 4 peer asks + 1 seat ask per miss. It finds 99.9999% of misses
   at k=3. A random sideways walk should not be specified.
2. **Revocation sources.** Never one sticky source. Ask two per check, one of them a
   seat where reachable (1.01 rounds at f=50%; 0.42 core per 1M nodes at hourly
   checks). Peers only: two rotating peers (1.88 rounds at f=50%).
3. **Referral order.** Round-robin. Ranking by self-reported free slots hands the list
   to Sybils.
4. **Referral freshness window.** A self-report older than 600 s is not referred
   (1.1% of entries bad, 1.5e-6 all three bad). At 1 h, 6.5% are bad.
5. **Custody.** k=4 holding claims on home/server nodes across owners, with repair
   within 1 day. Phones' claims do not count toward k.
6. **Seat replicas.** Either seats stop being full replicas of the federation tier
   past about 174k nodes (3 seats) or 696k nodes (9 seats), or the seat class is
   raised for seat-to-seat replication.

## Contradictions with the referral-only goal

- The seat floor's seat-to-seat replication, together with "pull from the seat" as the
  fallback, caps multi-seat federations below 1M nodes at the shaped seat class. In
  referral-only mode the seat stops being the federation tier's full replica.
- Phone-heavy populations (e < 1/3) are short of slots at every N. Referral moves load
  but does not create it; homes/servers are required.
- Revocation freshness keeps the seat on a per-node periodic duty. It is cheap, but it
  is not referral-only.
- The rendezvous mailbox (federation-scope anonymous delivery) stays on the seat and is
  not modelled.
- W1 depends on edge machinery that does not exist at v47.4.1: holding-claim repair,
  HRW custodian ranking, and pull-through (#1108 gap).
