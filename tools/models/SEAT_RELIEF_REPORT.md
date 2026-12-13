# Seat relief to referral-only: model and limits

Edge v47.4.1 (4060272a), 2026-12-13; issues #1108 and #935. Every number comes from
`python3 -I tools/models/seat_relief.py` (closed-form, plus a seeded discrete-event
simulation at N = 10,000 over 48 h), and the same run gives the same output. Section
letters match the script. Sections L and N use CC's pinned custody text: rank
SHA-256("ciris-custody/v1/rank" ‖ custody key ‖ kid), one place per owner; device
classes server, embedded and service only; fetch order of one signer node, then the
first 3 of the custody order, then one seat.

## Rule inputs: current recommendations

| # | Item | Recommendation | Numbers CC may cite | Section |
|---|---|---|---|---|
| 1 | Proxy walk | Ask the signer node, then up to ten places of the custody order in turn, then 1 seat (CC's branch text). No random sideways walk. | at 30% budget refusals: ten finds 99.9996% in 1.68 asks/miss, three finds 98.62%; a random walk finds 48.7% at 1M | A, O4 |
| ~~2~~ | ~~Owner budget floor of 1.5× mean load~~ | **Superseded**: CC rejects it, because a budget is consent and no row; row 1's ten places replace it | (refusals ≈ 0 at 1.5×, 0.54% at 1.2×) | G, L1 |
| 2′ | Fan-out of 10 | **Reinstated** (O4); it was struck in the previous revision | — | G, O4 |
| 3 | Referral selection | Round-robin selects. A record only orders the nodes named, and only first-hand records count. | Sybil share of first dials: σ first-hand, 3σ ordering-only, 100% if the record selects | B2, H |
| 4 | Referral freshness | Do not refer a self-report older than 600 s | 1.1% of entries bad; all 3 bad 1.5e-6 | F |
| 5 | Revocation | Check every 15 min against two sources, one a seat where reachable. Never one fixed source. | mean exposure 8 min, p99 15 min; 1.67 cores per 1M nodes (new link); 1.01 rounds at 50% withholding | B, I |
| 6 | Custody count | k = 4 live claims on custody-class nodes, spread across owners, repaired within 1 day | 0.37 rows lost per year at 1M; unreachable 1.9e-8 | E |
| 7 | Claims | A live claim needs a TTL of 1 h or less; a lapsed claim reads as unknown | unreachable 1.2e-8 at k=4 | J |
| ~~7′~~ | ~~Phone dilution of the walk (J2)~~ | **Gone under the pin**: phones are not eligible | — | J |
| 8 | Rank salt | The first two places of the order are salted; salted places must come FIRST in the fetch order | ground row unavailable 2.2e-4 to 2.1%, against 47% unsalted | L, N, O3 |
| 8a | Period value | salt_t = H(label ‖ row id of the standing census composite of ONE charter-named class for period t). With no standing composite: salt_t = H(salt_last ‖ t), and the eligible set stays frozen at the last standing composite. Never fall back to the unsalted rank. | the attacker's capture share rises from s² to about (1 + 2/S)s²; an unsalted fallback hands the attacker 2/S of all periods | O1 |
| 8b | Node age | The node's occurrence is ordered before the composite by receipts from the receipt quorum of Transparency Services (CC 2.6.1.11); no set commitment in the composite | one lying TS can grind after seeing the value; the quorum stops it. A liar aggregator pair can pick the set under (b). | O2 |
| 8c | Withdrawal fetch | After a fetch serves a row, a second ask, to a salted custodian other than the one that served, asks what has ended the row | received without its withdrawal: 0.48% → 0.010% at 1% attacker owners, 47% → 0.022% for a ground row; costs 4,721 asks/s at 1M | O3 |
| 9 | Custody Miss | Signed and bound to the asker's nonce. A node with no claim is passed over, to k+3. A pair of an in-force claim and a signed Miss is a publishable verdict. | raises a ground-row attack from 3 to 7 owners; does not close it | N3 |
| 10 | Owner age | Not a bound on its own; it prices the attack only once verdicts burn owners | 2,880 aged owners burned per day of denial | L3, N2 |
| 11 | Directory copy | A complete X-Wing copy only on custody classes; phones and laptops fetch keys on demand | a phone's first sync takes 40 days at 1M; cellular churn budget breaks at 28k | M |
| 12 | Mailbox | Stays on a serve seat unless polls go through a proxy, rankers have pre-salt standing, and k ≥ 5 | k=5 delivers 99.7% at 30% withholding | K |
| 13 | Seat replicas | Past 174k nodes (3 seats) or 696k (9 seats), seats stop being full replicas or the seat class rate rises | seat-to-seat ingest ceiling | Ceiling |

## Findings

**(A) Walk.** Random sideways asks cannot reach the tail of popularity. Directed asks
find rows at any N.

| N | served at proxy | random walk, A=6 | A=6, Zipf 0.8 | directed, k=3 | sideways asks/request |
|---|---|---|---|---|---|
| 1k | 78.1% | 86.4% | 82.5% | 100% | 0.32 |
| 100k | 51.2% | 57.4% | 25.6% | 99.9999% | 0.72 |
| 1M | 43.3% | 48.7% | 13.7% | 99.9999% | 0.84 |

The seat choice from #935 does not change the find rate while seats are full replicas.
It spreads pull-ups 1/S per seat and adds one fallback ask.

**(B) Revocation, mean rounds of 30 s to hold the newest snapshot.**

| withholding f | 1 fixed source | 1 rotating | 2 rotating peers | peer + seat |
|---|---|---|---|---|
| 0 | 1.64 | 1.64 | 1.27 | 1.01 |
| 30% | never, for 30% of askers | 2.14 | 1.53 | 1.01 |
| 50% | never, for 50% of askers | 2.77 | 1.88 | 1.01 |

**(C) First boot** (simulated; 3 seat asks; full peers refer onward to depth 2).

| homes | phones eligible | boot fail | mean / p99 | dials | homing links unmet |
|---|---|---|---|---|---|
| 30% | 33% | 0 of 1,260 | 4.0 s / 4 s | 4.0 | 0% |
| 10% | 33% | 0 | 4.0 / 4 | 4.0 | 0.02% |
| 5% | 20% | 0.32% | 4.3 / 12 | 4.5 | 33% |
| 0% | 20% | 0.56% | 4.6 / 14 | 5.0 | 46% |

When slots are short, boot still succeeds but takes a slot from someone else. Slot
supply needs an eligible fraction e ≥ 1/3 at every N.

**(D) Seat at 100% referral.**
- A seat answers 500 referrals/s per core, 4,000/s per 8-core seat; the NIC allows
  4,385/s.
- Proxies carry 3.92 clients on average, p99 and max 6 of 6 serve slots. That is
  147 row asks/h, about 3% of link budget.
- Seat referral demand is 0.013 per node per day when peers refer re-homes, and 1.48
  when only the seat refers.
- Today's full replication sessions cost 531 cores at 1M nodes and grow with N².
  Referral-only is 2,000 to 15,000 times cheaper per device.

**(E) Durability, loss per row per year, 1-day repair.**

| k | home/server custodians | 7-day repair | unreachable | rows lost/yr at 1M |
|---|---|---|---|---|
| 3 | 5.6e-6 | 2.7e-4 | 1.6e-6 | 67 |
| 4 | 3.1e-8 | 1.0e-5 | 1.9e-8 | 0.37 |
| 5 | 2.1e-10 | 4.8e-7 | 2.3e-10 | — |

**(F) Referral freshness.**

| report age | dead on arrival | full on arrival | all 3 bad |
|---|---|---|---|
| 600 s | 0.53% (sim 0.87%) | 0.61% | 1.5e-6 |
| 1 h | 2.9% | 3.7% | 2.7e-4 |
| 4 h | 10.4% | 14.7% | 0.01 |

**(H) Sybils against a vouched record.** A Sybil ring's mutual vouching beats every
honest record at N ≥ 10k.

| Sybil share | record selects | round-robin, record orders | first-hand only |
|---|---|---|---|
| 1% | 100% | 3.0% | 1% |
| 5% | 100% | 14.3% | 5% |
| 20% | 100% | 48.8% | 20% |

**(I) Revocation check interval, per 1M nodes.**

| interval | seat asks | cores (new / standing link) | mean / p99 exposure |
|---|---|---|---|
| 5 min | 3,333/s | 5.0 / 1.0 | 3 / 5 min |
| **15 min** | 1,111/s | 1.67 / 0.33 | 8 / 15 min |
| 1 h | 278/s | 0.42 / 0.08 | 31 / 60 min |
| 6 h | 46/s | 0.07 / 0.01 | 3.0 / 6 h |

A 15-minute check lowers the ceiling for this rule to 4.8M nodes per seat.

**(J) Live claims.** With a 1 h TTL, phones held 2.4% of reachable custody before the
pin, and unreachable at k=4 was 1.2e-8. Re-placement traffic is 0.34 MB/s per 1M nodes.

**(K) Mailbox on k custodians.** Delivery with the receiver fetching 1 h later:

| k | f = 0 | f = 10% | f = 30% |
|---|---|---|---|
| 3 | 99.999% | 99.84% | 96.9% |
| 5 | 100% | 99.998% | 99.70% |

- Latency averages 32 s with a 60 s poll. Each custodian sees 0.018 polls/s and holds
  about 35 KB.
- What breaks: polling reveals the receiver; ranks can be ground; mail has no
  possession proof; there is no repair at hour scale.

**(L) Pinned custody order.**

Budget refusals send misses to the seat:

| refused | found by peers | seat load at 1M | no signer route: seat load |
|---|---|---|---|
| 10% | 99.936% | 3/s | 6/s |
| 30% | 98.62% | 65/s | 138/s |

Grinding one chosen row:
- **Cost:** 3 minted owners, 3 nodes, and 3 × the rank set in tries: 600,000 at 1M,
  or 12 core-seconds.
- **When it bites:** the row is unavailable whenever its signer is offline and no seat
  holds it.
- **Revocation hiding:** capturing an old row hides its withdrawal too.
- **Owner age** bounds nothing.
- **Node age** protects only rows younger than D.
- **Honest cost of D** (at 1%/day growth): 6.8% of owners shut out at 7 d, 26% at
  30 d, 59% at 90 d.
- **False device_class:** the one-place cap ends it. No row becomes all-Sybil; an owner
  with 20% of the rank set sits in 49% of rows and costs one wasted ask there.

**(M) Directory copy.** Sections A, D and G did not assume a complete copy.

| N | stored | first sync | phone Wi-Fi / home first sync | churn | per month |
|---|---|---|---|---|---|
| 10k | 12 MB | 49 MB | 0.4 / 0.2 d | 1.1 MB/d | 33 MB |
| 100k | 122 MB | 489 MB | 4 / 2 d | 11 MB/d | 0.33 GB |
| 1M | 1.2 GB | 4.9 GB | 40 / 20 d | 109 MB/d | 3.3 GB |

| budget | breaks above |
|---|---|
| first sync within 1 h, phone / home | 1k / 2k |
| cellular churn ≤ 10% | 28k |
| phone-Wi-Fi churn ≤ 10% | 111k |
| 1 GB cellular a month | 307k |
| 500 MB phone storage | 411k |

**(N) Second opinion and secret shopper**, ground row, seat not holding.

| case | P(unavailable), 1% / 5% / 20% attacker owners | asks/miss |
|---|---|---|
| base | 0.47 | 2.41 |
| random claim-holder, honest claims persist | 0.20 | 2.41 |
| … plus 10 minted claims | 0.36 | 2.41 |
| one beacon place | 0.010 / 0.029 / 0.098 | 2.41 |
| two beacon places | 2.2e-4 / 1.8e-3 / 0.021 | 1.97 |

| secret-shopper period | probes | seat cores (new link) | verdict cycle | aged owners burned per day of denial |
|---|---|---|---|---|
| 1 d | 640/s | 2.9 | 12 h | 6 |
| 1 h | 15,351/s | 69 | 31 min | 139 |
| signed Miss / miss-triggered | fallback rate | ≈0 | 1.5 min | 2,880 |

- **Random claim-holder** is gameable by minting claims (possession challenges cost the
  attacker nothing) and by filtering the claim set.
- **Uniform probes** miss a victim-targeted withholder.
- **A local verdict** never restores the row.
- **A shared verdict** must be the target's own claim plus its signed Miss, or anyone
  can frame anyone. Over-budget nodes never claimed, so they are never counted.
- **The hole** that remains: a ground node that never claims withholds legally.
- **Beacon cost:** one row copy per row per period, 0.57 MB/s per 1M nodes.

**(O) The period value; node age; the withdrawal path; three against ten.** Read from
CC rc24-seat-relief at f5dff079: sections 6.1.9 and 2.6.1.11, and the custody and fetch
text.

*O1. Which composite, and a period with none.* Use one class named in the charter, the
node-count class, which every eligible node returns. Take the salt from the composite's
row id, which covers both partials' field sums, so a single aggregator cannot compute
it ahead.

A hash over all classes is the wrong choice: a reader missing one composite computes a
different order, and one liar seat sits in some class's pair most periods. With one
class it can contest only the 2/S of periods in which it aggregates that class.

| attacker owners | no liar | unsalted fallback, S=9 | freeze last, S=9 | chain, S=3 / S=9 | chain, all-class hash |
|---|---|---|---|---|---|
| 1% | 1.0e-4 | 0.22 | 1.3e-4 | 1.7e-4 / 1.2e-4 | 1.9e-4 |
| 5% | 2.5e-3 | 0.22 | 3.2e-3 | 4.2e-3 / 3.1e-3 | 4.7e-3 |
| 20% | 0.04 | 0.25 | 0.05 | 0.07 / 0.05 | 0.07 |

The table shows the share of periods in which a chosen row's two salted places are both
the attacker's. A colluding pair of aggregators breaks every variant, because varying
the accepted token set yields 2^d values: at 5% owners, 10,000 candidates capture with
certainty. Two liar seats of nine are drawn together for a class in 2.8% of periods.

*O2. Node age.* Sections L and N assumed an honest beacon and an age every reader
judges alike.
- Under (a), a lying Transparency Service that delays logging the composite grinds
  after seeing it: 200,000 keygens per place at 1M, plus one aged owner. Requiring the
  receipt quorum removes that power from any single service.
- Under (b), one liar aggregator can only contest. A liar pair chooses the set: it drops
  the honest nodes ranked above its own, which needs no grinding.
- Prefer (a) with the quorum. It also keeps node ids out of the census.

*O3. Withdrawal path.* One place suffices to serve a row without its withdrawal.

| attacker owners | random: pinned or salted | random + second ask | ground: pinned | 1 salted first | 2 salted first | 1 salted + second ask |
|---|---|---|---|---|---|---|
| 1% | 0.48% | 0.010% | 47% | 1.02% | 0.48% | 0.022% |
| 5% | 2.38% | 0.145% | 47% | 2.88% | 2.38% | 0.176% |
| 20% | 9.49% | 1.99% | 47% | 9.85% | 9.50% | 2.06% |

A salted place behind a ground one changes nothing. Yes, a fetch needs two sources for
what ended the row, as a revocation check does. It costs one small ask per served
fetch: 4,721/s at 1M, or 0.024/s per custody node.

*O4. Three against ten.* Ten is correct, beacon or not. Refusals are real once the
budget floor is gone, and ten costs about 0.02 more asks per miss.

| refused | attacker owners | 3: find / asks | 10: find / asks |
|---|---|---|---|
| 10% | 5% | 99.825% / 1.55 | 99.9991% / 1.56 |
| 30% | 0 | 98.62% / 1.66 | 99.9996% / 1.68 |
| 30% | 20% | 95.81% / 1.77 | 99.740% / 1.84 |

With an unsalted rank, denying a chosen row costs 3 places against three asks and
k = 4 places against ten, since only the first k acceptors hold. With a salt the
attacker cannot choose the row at all.

## Ceiling (referral-only)

| seats | referrals (peers refer) | referrals (seat-only) | 10% launch hour | 2-source revocation at 1 h | seat-to-seat ingest |
|---|---|---|---|---|---|
| 1 | 25.8G | 233M | 120M | **19.2M** | 659M (NIC) |
| 3 | 77G | 699M | 360M | 58M | **174k** |
| 9 | 232G | 2.1G | 1.1G | 173M | **696k** |

Seat-to-seat ingest binds only while seats remain full replicas. Slot supply (e ≥ 1/3)
binds at every N.

## Contradictions with the referral-only goal

1. Full seat replicas plus pull-from-seat cap multi-seat federations below 1M at the
   seat class rate.
2. Phone-heavy populations are short of slots at any N.
3. Revocation keeps a periodic duty per node on the seat.
4. Without a beacon, custody under the pinned rank can be ground.
5. A complete directory copy on phones fails at first contact past about 10k nodes.
6. Pull-through, holding-claim repair and custody ranking do not exist in edge at
   v47.4.1.

## Appendix: parameters and methods

| Parameter | Value | Source |
|---|---|---|
| shaped links; referrals per refusal | 8; 3 | CC 5.4.3; `shape/book.rs`, `shape/mod.rs` |
| homing links per node | 2 of 8, leaving 6 to serve | #935; inference |
| round; handshake timeout | 30 s; 15 s | `replicate.rs`; `peer.rs` |
| seat class | 33,000 B/s, rho 0.5 | `shape/mod.rs` |
| mailbox bounds | 16 MiB, 8,192 recipients, 2 h | `mailbox.rs` |
| homes+servers / phones; anonymous | 30% / 70%; 5% | assumption |
| home MTBF / MTTR; phone eligible | 7 d / 2 h; 8 h on, 16 h off | assumption |
| custody-class share (pinned eligibility) | 20% of nodes | assumption |
| rows/node; size; writes/day; fetches/h; held | 12; 4 KB; 4; 30; 2,000 | assumption |
| Zipf s | 1.0 (0.8 and 1.2 swept) | assumption |
| referral answer; head answer; MayReceive | 2 ms; 1.5 ms; 10 µs | assumption |
| seat | 8 cores, 1 Gb/s | assumption |
| holder permanent loss | home 0.5/yr, phone 1/yr | assumption |
| directory key; on the wire; churn | 1,216 B; ~4.9 KB; 2 per node per 90 d | CC 5.4.6; assumption |
| grinding try; verdict propagation; re-registration | 20 µs keygen; 60 s; 10 min | assumption |

| Result | Method (in `seat_relief.py`) |
|---|---|
| A random walk | request-weighted Zipf over log-spaced bins; holding from 1 − e^(−Mz) |
| A, G, L directed walks | exact sequence or dynamic program over ranked asks |
| B, H, I revocation | geometric rounds against an honest-spread curve 1 − 0.5^n |
| C, D, F proxy load and first boot | discrete-event simulation, round-robin over stale self-reports |
| E durability | absorbing continuous-time Markov chain, one repair at a time |
| J live claims | closed-form renewal reward over on/off spells and the claim TTL |
| K mailbox | independent custodian availability over the deposit-to-fetch gap |
| L2, N grinding | each try beats the honest minimum with probability 1/(rank set + 1) |
| N2 shopper | ln(100) × R probes per period |
| Ceiling | seat capacity divided by per-node demand for each binding term |
