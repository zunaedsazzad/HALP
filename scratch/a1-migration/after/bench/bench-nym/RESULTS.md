# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP

Generated 2026-12-26T10:17:43.685Z by `wallet-sdk/bench-nym.mjs`. 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1, governor powersave, load 2.83 → 1.34. Medians of 15 logins after one warm-up; p05–p95 in brackets for HALP (raw values in bench-nym.json).

## HALP (does not depend on N)

| | Prove (ms) | Verify (ms) | Verify incl. parse (ms) | Issue (ms) | Login bytes |
|---|---|---|---|---|---|
| one core | 544 [525–595] | 80.6 [78.2–105] | 92.6 [88.6–116] | 122 | 2,653 (1,136 in binary) |
| all cores (12 snarkjs threads) | 215 [211–242] | 80.3 [78.6–88.6] | 91.9 [89.8–99.7] | 122 | same |

## CFRG, one core

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |
|---|---|---|---|---|---|---|---|
| 1 | 99.2 | 53.5 | 59.6 | 49.1 | 102 | 71.8 | 648 |
| 10 | 150 | 59.8 | 77.3 | 52.5 | 188 | 91.7 | 936 |
| 50 | 377 | 91.3 | 155 | 67.8 | 571 | 154 | 2,216 |
| 100 | 658 | 121 | 254 | 83.3 | 1050 | 217 | 3,816 |
| 200 | 1228 | 179 | 450 | 111 | 2015 | 334 | 7,016 |
| 500 | 2930 | 343 | 1041 | 187 | 4905 | 652 | 16,616 |
| 1000 | 5809 | 548 | 2037 | 294 | 9809 | 1064 | 32,616 |

## Where HALP becomes cheaper than CFRG (one core)

Read between neighbouring measured N (1, 10, 50, 100, 200, 500, 1000); nothing is extrapolated. "every N": HALP is already cheaper at N = 1. "never up to 1000": CFRG stayed cheaper at every measured N.

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| prove time | N ≳ 79 | N ≳ 991 |
| verify time | N ≳ 11 | N ≳ 90 |
| login size (HALP as measured) | N ≳ 63 | N ≳ 63 |
| login size (HALP in binary) | N ≳ 14 | N ≳ 14 |
| issuance time | N ≳ 2 | N ≳ 24 |

Times are library-bound: CFRG and HALP Leg A and D-link run on noble (JavaScript), HALP Groth16 on snarkjs
(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not
library-bound.
