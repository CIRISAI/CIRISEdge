Ceilings: home 1 packet / 11 s, phone-wifi 1 packet / 22 s, phone-cellular 1 packet / 88 s
Relay supply: home relay (L=4, home links) 0.364 crossings/s, server relay (L=4, server links) 0.909 crossings/s

#### Relays: home relay (L=4, home links), supply 0.364 crossings/s, headroom kept for real rows = 50%

| anonymous class | k (anon : relay) | u at f=1 | u at f=0.5 | u at f=0.25 | u at f=0.125 | f_max (H=0.5) |
|---|---|---|---|---|---|---|
| home | 0.3:1 | 0.23 | 0.11 | 0.06 | 0.03 | 1.00 |
| home | 1:1 | 0.75 | 0.37 | 0.19 | 0.09 | 0.67 |
| home | 3:1 | 2.25 | 1.12 | 0.56 | 0.28 | 0.22 |
| home | 10:1 | 7.50 | 3.75 | 1.88 | 0.94 | 0.07 |
| phone-wifi | 0.3:1 | 0.11 | 0.06 | 0.03 | 0.01 | 1.00 |
| phone-wifi | 1:1 | 0.37 | 0.19 | 0.09 | 0.05 | 1.00 |
| phone-wifi | 3:1 | 1.12 | 0.56 | 0.28 | 0.14 | 0.44 |
| phone-wifi | 10:1 | 3.75 | 1.88 | 0.94 | 0.47 | 0.13 |
| phone-cellular | 0.3:1 | 0.03 | 0.01 | 0.01 | 0.00 | 1.00 |
| phone-cellular | 1:1 | 0.09 | 0.05 | 0.02 | 0.01 | 1.00 |
| phone-cellular | 3:1 | 0.28 | 0.14 | 0.07 | 0.04 | 1.00 |
| phone-cellular | 10:1 | 0.94 | 0.47 | 0.23 | 0.12 | 0.53 |

#### Relays: server relay (L=4, server links), supply 0.909 crossings/s, headroom kept for real rows = 50%

| anonymous class | k (anon : relay) | u at f=1 | u at f=0.5 | u at f=0.25 | u at f=0.125 | f_max (H=0.5) |
|---|---|---|---|---|---|---|
| home | 0.3:1 | 0.09 | 0.04 | 0.02 | 0.01 | 1.00 |
| home | 1:1 | 0.30 | 0.15 | 0.07 | 0.04 | 1.00 |
| home | 3:1 | 0.90 | 0.45 | 0.23 | 0.11 | 0.56 |
| home | 10:1 | 3.00 | 1.50 | 0.75 | 0.38 | 0.17 |
| phone-wifi | 0.3:1 | 0.04 | 0.02 | 0.01 | 0.01 | 1.00 |
| phone-wifi | 1:1 | 0.15 | 0.07 | 0.04 | 0.02 | 1.00 |
| phone-wifi | 3:1 | 0.45 | 0.23 | 0.11 | 0.06 | 1.00 |
| phone-wifi | 10:1 | 1.50 | 0.75 | 0.38 | 0.19 | 0.33 |
| phone-cellular | 0.3:1 | 0.01 | 0.01 | 0.00 | 0.00 | 1.00 |
| phone-cellular | 1:1 | 0.04 | 0.02 | 0.01 | 0.00 | 1.00 |
| phone-cellular | 3:1 | 0.11 | 0.06 | 0.03 | 0.01 | 1.00 |
| phone-cellular | 10:1 | 0.38 | 0.19 | 0.09 | 0.05 | 1.00 |

#### Mean wait for a real packet's slot, 1/r (s)

| class | f=1 | f=0.5 | f=0.25 | f=0.125 |
|---|---|---|---|---|
| home | 11 | 22 | 44 | 88 |
| phone-wifi | 22 | 44 | 88 | 176 |
| phone-cellular | 88 | 176 | 352 | 704 |
