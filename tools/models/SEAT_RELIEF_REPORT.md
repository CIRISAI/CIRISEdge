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
- The rendezvous mailbox (federation-scope anonymous delivery) stays on the seat; section
  (K) models moving it to custodians.
- W1 depends on edge machinery that does not exist at v47.4.1: holding-claim repair,
  HRW custodian ranking, and pull-through (#1108 gap).

# Follow-up runs (CC review, 2026-12-13)

## (G) W1 under owner budgets; rows with no author

A custodian is a node whose owner's budget admits the row (CC 6.1.5 B3). Placement
walks H(row‖peer) over nodes that offered, and a node over budget refuses, so the
next in rank takes the row. The finder walks the same ranking. Custody demand is
k × 12 rows per node over the home share: 168 rows (0.69 MB) per home at k=4,
independent of N.

Refusal share b, given a per-owner budget B and HRW-spread (Poisson) load
[assumption]:

| B / mean load | 0.9 | 1.0 | 1.2 | 1.5 |
|---|---|---|---|---|
| b | 92% | 53% | 0.54% | ~0 |

A b of 10–30% needs budgets near the mean load. Find rate / asks per miss, k=4, with
F ranked nodes asked:

| b | author, F=3 | author, F=5 | anonymous, F=3 | anonymous, F=5 | F for 99.999%: author / anonymous |
|---|---|---|---|---|---|
| 0 | 99.9999% / 1.48 | 100% / 1.48 | 99.9997% / 1.01 | 100% / 1.01 | 3 / 3 |
| 10% | 99.933% / 1.53 | 99.9992% / 1.53 | 99.858% / 1.12 | 99.998% / 1.13 | 5 / 6 |
| 20% | 99.56% / 1.59 | 99.980% / 1.60 | 99.06% / 1.26 | 99.958% / 1.27 | 7 / 8 |
| 30% | 98.60% / 1.66 | 99.866% / 1.68 | 97.03% / 1.41 | 99.716% / 1.44 | 10 / 10 |

- Refusals lengthen the tail of the walk, not its mean: asks per miss stay under 1.7.
- An anonymous row costs fewer asks, because no author ask comes first, but it needs
  one more rank to reach the same tail.
- So the bound should be stated as a fan-out of F = 10 ranked nodes, not 3. Mean cost
  barely moves.

## (H) Sybils against a peer-measured record

Sybils vouch for each other, so every Sybil's record is σ·N_e − 1, above any honest
record at N ≥ 10k. The table shows the share of first-dialled referred peers that are
Sybil, with revocation rounds (one rotating source / peer + seat) in parentheses.

| Sybil share | record selects | round-robin selects, record orders | selection capped at 2× fair share | first-hand records only |
|---|---|---|---|---|
| 1% | 100% (never) | 3.0% (1.7 / 1.01) | 2.0% | 1.0% |
| 5% | 100% (never) | 14.3% (1.8 / 1.01) | 10% | 5.0% |
| 20% | 100% (never) | 48.8% (2.7 / 1.01) | 40% | 20% |

- If the record selects, the list is all Sybil at any σ, and every stranger's first
  peer is a Sybil.
- The CC reading ("orders the nodes named") already bounds the Sybil share at
  1 − (1 − σ)³ ≈ 3σ.
- Counting only first-hand records brings it to σ, the round-robin floor.

## (I) Revocation check interval

Two sources per check, one a seat where reachable. Figures are per 1M nodes, summed
over all seats.

| interval | seat asks | cores (new / standing link) | bytes | mean / p99 exposure | peers only, f=30% |
|---|---|---|---|---|---|
| 5 min | 3,333/s | 5.0 / 1.0 | 13.7 MB/s | 3.0 / 5 min | 3.5 min |
| **15 min** | 1,111/s | 1.67 / 0.33 | 4.6 MB/s | 8.0 / 15 min | 9.5 min |
| 1 h | 278/s | 0.42 / 0.08 | 1.1 MB/s | 31 / 60 min | 36 min |
| 6 h | 46/s | 0.07 / 0.01 | 0.2 MB/s | 3.0 / 6 h | 3.6 h |

**Recommendation: 15 minutes.** A revoked key stays accepted for 8 minutes on
average and at most 15. It costs 1.67 cores per 1M nodes, shared across the seats.
That is 2.3% of nine 8-core seats, and the ceiling for that rule drops from 19M to
4.8M per seat. 1 h is the cheapest interval that still keeps exposure under an hour.

## (J) Phone custody under the uniform rule

The uniform rule: a live, possession-weighted claim counts toward k; a lapsed claim
reads as unknown, and the slot re-places on the next in rank. Phones are 44% of
nodes offering. The model assumes a phone off its charger does not renew its claim.

| claim TTL | counted and reachable | counted, absent (dilutes k) | phone share of reachable custody | unreachable at k=4 | re-placements/row/day |
|---|---|---|---|---|---|
| 15 min | 99.31% | 0.23% | 3.3% | 2.2e-9 | 0.87 |
| 1 h | 98.95% | 0.74% | 2.4% | 1.2e-8 | 0.60 |
| 6 h | 98.69% | 1.28% | 0.3% | 2.9e-8 | 0.05 |
| 24 h | 98.82% | 1.18% | 0% | 1.9e-8 | ~0 |

For comparison, a homes/servers-only class rule gives 1.9e-8 unreachable.

- The uniform rule alone keeps phones from diluting k. A phone's claim lapses within
  hours, and its slot migrates to a node that stays, so phones hold 0–3% of
  reachable custody.
- Durability matches section (E) at k=4: the counted set is refilled within TTL +
  0.5 h, and lapsed copies still exist.
- Re-placement traffic at a 1 h TTL is 0.34 MB/s per 1M nodes, or 1.2 B/s per home.

The cost moves to the walk. If custody ranks over the nodes offering now, offering
phones that hold nothing look like refusals (b = 43%). The walk then finds 96.1% at
F=3 and needs F=14 to reach 99.999%. The uniform fix: rank custody over nodes that
offered custody for the period (#935-style period salt), so a phone that offers only
while charging does not enter the ranking.

## (K) Federation-scope mailbox on k custodians

The mailbox is ranked H(mailbox‖node‖period) over nodes that offered for the period.
The sender deposits to all k; the receiver polls. Delivery success when the receiver
fetches 1 min / 1 h after the deposit, by withholding share f:

| k | f = 0 | f = 10% | f = 30% |
|---|---|---|---|
| 1 | 98.7 / 98.1% | 88.8 / 88.3% | 69.1 / 68.7% |
| 3 | 100 / 99.999% | 99.86 / 99.84% | 97.05 / 96.93% |
| 5 | 100 / 100% | 99.998 / 99.998% | 99.72 / 99.70% |

Load at 1M nodes (10% of nodes receive anonymously, 2 envelopes an hour each, poll
every 60 s, k=3):
- Latency averages 32 s, and is half the poll interval plus one dial.
- Each custodian sees 0.018 polls/s and 2.1 deposits an hour, and holds about one
  mailbox (34.5 KB), far inside the 8,192-recipient and 16 MiB bounds of
  `mailbox.rs`.
- The same traffic on seats is 1,667 polls/s.

What breaks:
1. **The receiver reveals itself.** Polling arbitrary peers links the mailbox id to
   the receiver's transport identity. A seat is one trusted watcher; k custodians are
   k untrusted ones that rotate every period. Polls must go through the receiver's own
   proxy or the onion tier, which costs one hop or more of latency.
2. **Capture by grinding.** An attacker holding all k ranks drops or logs the mail. At
   random, an attacker with share σ captures a mailbox with probability σ^k (5% gives
   1.3e-4 at k=3). If keys minted after the period salt is known can rank, though,
   winning one rank takes about 71k hash tries, cheap unless each try costs a standing
   node. The ranking must admit only nodes whose standing predates the salt.
3. **Withholding.** Mail tolerates no withholding without k ≥ 5 (f = 30% at k=3 loses
   3%). Unlike rows, mail has no possession proof that a custodian can be challenged on.
4. **No repair at hour scale.** A custodian that leaves takes its mail with it.

Verdict: an hour-scale mailbox on k=5 custodians matches the seat on delivery and
removes its load. It is only safe with three new rules: polling via a proxy,
pre-salt standing, and k ≥ 5. Without them, the CC MUST (mailbox on a serve seat)
should stand.

## Rule text inputs added

7. **Walk fan-out.** The proxy may ask up to F = 10 ranked nodes. Custody ranks only
   nodes that offered custody for the period.
8. **Referral order.** Round-robin selects; a record only orders the nodes named, and
   only first-hand records count.
9. **Revocation check.** Every 15 minutes, two sources, one a seat where reachable.
10. **Claims.** A live claim needs a TTL of 1 h or less; a lapsed claim reads as
    unknown. No class rule is needed.
11. **Mailbox.** It may leave the seat only under the three conditions in (K).

# CC's pinned custody text (2026-12-13): runs L and M

Pinned inputs, used exactly as given:
- **Rank:** SHA-256("ciris-custody/v1/rank" ‖ custody key ‖ node kid), lowest first,
  at most one place per owner.
- **Eligible:** device class server, embedded or service; phones and laptops are out.
- **Fetch order:** one signer node, then the first 3 of the custody order, then one
  seat.

What the pin changes in earlier sections:
- Phones cannot enter the ranking, so J2's dilution of the walk is gone.
- G's fan-out of 10 no longer applies. Refusals now go to the seat instead (L1).

## (L) Budgets, grinding, false device_class

**L1. Budgets under the pinned order (k=4).** At 1M nodes, 4,721 misses/s reach a
proxy. The seat's share of them:

| refused b | found by peers | seat load at 1M | no route to signer: found | seat load |
|---|---|---|---|---|
| 0 | 99.9999% | 0/s | 99.9998% | 0/s |
| 10% | 99.936% | 3/s | 99.865% | 6/s |
| 30% | 98.62% | 65/s | 97.07% | 138/s |

A fetch that reaches the seat succeeds only if the seat holds the row. So budgets of
at least 1.5× mean custody load (b ≈ 0, about 1 MB per owner) are needed, or seats
stay replicas.

**L2. Grinding one chosen row.** Only the first three places are ever asked, so the
attacker needs just those three:

| N | rank set (20% of N) | hash tries | core time (keygen per try) | owners | nodes |
|---|---|---|---|---|---|
| 10k | 2,000 | 6,000 | 0.1 s | 3 | 3 |
| 100k | 20,000 | 60,000 | 1.2 s | 3 | 3 |
| 1M | 200,000 | 600,000 | 12 s | 3 | 3 |

The row is then unavailable whenever the signer's node is offline (a phone signer is
offline 67% of the time) and no seat holds it.

A withdrawal is kept by the old row's custodians. So capturing an old row also hides
its withdrawal from everyone who looks it up by that row. This is the revocation-hiding
attack.

**L3. Age condition D.**
- Owner age alone bounds nothing. Three aged owners are bought once and reused for
  every chosen row, and each row still costs only the hash tries above.
- Adding node age ≥ D protects only rows younger than D days, because a fresh row's
  custody key is unpredictable. Old rows, and so their withdrawals, stay open to
  capture.
- Cost to honest owners: the share shut out of custody is 1 − e^(−gD). At 1%/day
  growth that is 6.8% at D = 7 d, 26% at 30 d and 59% at 90 d, which raises the
  custody load on the rest by 1.07×, 1.35× and 2.46×. At 0.1%/day growth it is 0.7%,
  3% and 8.6%.
- **What bounds it:** a rank salt that cannot be known when the attacker's nodes are
  made (a per-period beacon), with node age of at least one period. Capture is then
  random: an attacker with 1%, 5% or 20% of eligible owners captures the first three
  places of a row with probability 1e-6, 1.3e-4 or 8e-3 per period.

**L4. False device_class: one owner with many "server" nodes.** With a share s of the
rank set, under the one-place cap:

| s | rows it sits in | found | seat load at 1M | rows all Sybil (cap) | rows all Sybil (no cap) |
|---|---|---|---|---|---|
| 1% | 3.0% | 99.9997% | 0.01/s | 0 | 1e-6 |
| 5% | 14.3% | 99.999% | 0.05/s | 0 | 1.3e-4 |
| 20% | 48.8% | 99.997% | 0.15/s | 0 | 8e-3 |

The cap ends the single-owner attack: it now costs one Miss ask in the rows the owner
sits in. What remains is the multi-owner shape of L2.

**L5. Demotion.**
- Uptime demotion does not help: a withholder is up and answers.
- Per-owner demotion of a node that holds a claim but answers Miss costs each asker one
  ask per attacker owner. Its honest cost is false positives on owners with one node
  over budget.
- Neither recovers a row whose first three places are all the attacker's.

## (M) The complete X-Wing directory copy (CC 5.4.6)

**Plainly: sections A, D and G did not assume this copy.** W1 assumed only the eligible
id set (32 B × 0.3N), and proxy load counted row asks only. The copy supplies the id
set for free, but its sync is new load.

Costs per peer. Keys are 1,216 B each; in the signed row on the wire each is about
4.9 KB [assumption]; churn is 2 keys per node per 90 days [assumption]. Sync rides the
2 homing links at the node class's real rate:

| N | stored | first sync | first sync: phone Wi-Fi / home | churn | share of phone-Wi-Fi budget / cellular | per month |
|---|---|---|---|---|---|---|
| 10k | 12 MB | 49 MB | 0.4 d / 0.2 d | 1.1 MB/d | 0.9% / 4% | 33 MB |
| 100k | 122 MB | 489 MB | 4.0 d / 2.0 d | 11 MB/d | 9% / 36% | 0.33 GB |
| 1M | 1.2 GB | 4.9 GB | 40 d / 20 d | 109 MB/d | 90% / 359% | 3.3 GB |

Where it breaks a budget, by N:

| budget | breaks above |
|---|---|
| first sync within 1 h, phone Wi-Fi / home | 1k / 2k |
| cellular churn ≤ 10% of the link | 28k |
| phone-Wi-Fi churn ≤ 10% of the link | 111k |
| cellular data, 1 GB a month | 307k |
| phone storage, 500 MB | 411k |
| home storage, 10 GB | 8.2M |

A complete copy on phones fails first at first contact: a new phone cannot use the
directory for days once N passes about 10k. Proposal: phones and laptops keep a
partial copy and fetch keys on demand through their proxy. The complete copy belongs
on eligible custody nodes.

## Rule text inputs added (L, M)

12. **Rank salt.** The rank should take a period beacon unknown when nodes are made,
    with node age of at least one period. Owner age alone is no bound.
13. **Owner budgets.** At least 1.5× the mean custody load per owner, about 1 MB at
    k=4.
14. **Directory copy.** A complete copy is required only on custody-eligible classes.

## (N) Second opinion and secret shopper (pinned rank and order)

Setup: the seat does not hold the row. The ground row's first three places are the
attacker's, and its signer answers 53% of the time.

**N1. Second opinion.** The third ask goes either to (a) a claim-holder picked by local
randomness, or to (b) a place ranked with a per-period beacon salt.

| case | 1% attacker owners: P(unavailable) | 5% | 20% | find with no signer route, 5% | asks/miss |
|---|---|---|---|---|---|
| random owners, any variant | 4.8e-6 | 1.1e-4 | 4.3e-3 | 99.98% | 1.5 |
| ground row, base | 0.47 | 0.47 | 0.47 | 0 | 2.41 |
| ground, (a) honest claims persist (4 of 7) | 0.20 | 0.20 | 0.20 | 56% | 2.41 |
| ground, (a) + 10 minted claims | 0.36 | 0.36 | 0.36 | 23% | 2.41 |
| ground, (b) one beacon place | 0.010 | 0.029 | 0.098 | 94% | 2.41 |
| ground, (b) two beacon places | 2.2e-4 | 1.8e-3 | 0.021 | 99.6% | 1.97 |

**Variant (a) is gameable twice:**
- *Claim minting.* Each minted claim costs the attacker one owner and one node. N6
  challenges cost it nothing, because it really holds the row: possession is not
  service.
- *Claim filtering.* Whoever answers the claim-set lookup decides what the asker sees.
  If that is the custodians, the attacker hides the honest claims. A seat index of all
  claims would be 178 GB per seat at 1M nodes.

**Variant (b) costs:**
- One copy per row per period: 0.57 MB/s federation-wide at 1M nodes, about 246 KB a
  day per custody node.
- One signed beacon row per period.
- A new beacon place pulls the row from deeper custodians.

**N2. Secret shopper.** To catch one withholder of one chosen row within one period at
99%, probes must sample rows uniformly at ln(100) × R per period, each asking all three
places:

| period | probes | asks | seat cores (new / standing link) | bytes |
|---|---|---|---|---|
| 1 h | 15,351/s | 46,052/s | 69 / 14 | 189 MB/s |
| 24 h | 640/s | 1,919/s | 2.9 / 0.6 | 7.9 MB/s |

- Uniform probes catch only indiscriminate withholding. An attacker that withholds only
  from its victim's proxy is never caught.
- A miss-triggered audit is cheaper: probe the first three of exactly the rows whose
  fetch fell to the seat. Its load is the fallback rate (0 to 65/s at 1M) and it
  catches about one withholder per incident.

**What "caught" does:**
- *Local only:* the row never becomes available again. Other askers still ask the same
  three, and the pinned order has no fourth ask, so even the prober cannot fetch it.
- *Shared:* the row is available again after one verdict cycle, until the attacker's
  next pre-ground three take over. Re-grinding three places takes 12 s of keygen at 1M,
  which beats re-placement (0.5 h) every time. With a stock of pre-registered nodes, the
  row stays unavailable while the stock lasts.
- Each verdict burns 3 owners, so owner age ≥ D now prices the attack: the stock must
  be minted D days ahead.

| detection | verdict cycle | aged owners burned per day of denial |
|---|---|---|
| shopper, 1 d period | 12 h | 6 |
| shopper, 1 h period | 31 min | 139 |
| miss-triggered audit, or signed Miss | 1.5 min | 2,880 |

**What a shared verdict opens:**
- *Framing.* An unsigned report frames anyone. A verdict must be the target's own pair:
  its in-force claim plus its signed Miss bound to the asker's nonce. That pair is
  unforgeable.
- *Over budget.* An over-budget node never claimed the row, so it is never counted. A
  node that lost the row must withdraw its claim before answering.
- *The hole.* A ground node that never claims answers Miss legally, exactly as an
  over-budget node does. The pinned order still asks it, so neither shopper nor verdict
  ever catches it.

**N3. The cheapest rule without a beacon.** Of the second opinion (N1) and the secret
shopper (N2), only the beacon closes the attack. The cheapest bound without it has
three parts:
1. Custody Misses are signed and bound to the asker's nonce.
2. A ranked node with no in-force claim answers a signed "no claim" and does not use up
   one of the three asks. The walk continues down the rank to k + 3 = 7 nodes.
3. A signed-Miss pair is a shared verdict that skips the owner's places for that row.

Withholders must then claim (and be burned) or not claim (and be skipped). The attack
still succeeds with 7 places that never claim: 7 reusable owners and 1.4M tries at 1M
nodes. So the rule raises the price from 3 to 7 owners. **Closing the attack needs
unpredictability: two beacon-salted places, which cost one row copy per row per period.**

CC text needed:
- "a Miss for a custody ask is signed and names the row and the asker's nonce";
- "a node with no in-force claim is passed over and does not count toward the three";
- "the pair of a node's in-force claim and its signed Miss for that row is a row any
  node may publish; its owner's places for that row are skipped";
- and, to close: "two of the three places are ranked with the period beacon salt".
