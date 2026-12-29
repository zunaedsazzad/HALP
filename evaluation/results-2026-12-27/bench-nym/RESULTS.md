# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP

Generated 2026-12-26T21:59:49.222Z by `wallet-sdk/bench-nym.mjs`. 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1, governor powersave, load 3.55 → 1.58. Medians of 15 logins after one warm-up; p05–p95 in brackets for HALP (raw values in bench-nym.json).

## HALP (does not depend on N)

| | Prove (ms) | Verify (ms) | Verify incl. parse (ms) | Issue (ms) | Login bytes |
|---|---|---|---|---|---|
| one core | 550 [530–564] | 85.6 [77.7–95.1] | 96.1 [88.5–106] | 121 | 2,653 (1,136 in binary) |
| all cores (12 snarkjs threads) | 219 [211–242] | 81.1 [78.1–87.0] | 91.9 [89.3–99.4] | 121 | same |

## CFRG, one core

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |
|---|---|---|---|---|---|---|---|
| 1 | 99.7 | 55.2 | 59.6 | 50.7 | 101 | 73.0 | 648 |
| 10 | 151 | 62.3 | 77.8 | 54.6 | 188 | 95.7 | 936 |
| 50 | 380 | 94.2 | 157 | 69.8 | 575 | 159 | 2,216 |
| 100 | 665 | 127 | 256 | 86.1 | 1060 | 224 | 3,816 |
| 200 | 1235 | 187 | 453 | 116 | 2027 | 345 | 7,016 |
| 500 | 2955 | 352 | 1054 | 191 | 4974 | 673 | 16,616 |
| 1000 | 6269 | 564 | 2115 | 304 | 10587 | 1107 | 32,616 |

## Where HALP becomes cheaper than CFRG (one core)

Read between neighbouring measured N (1, 10, 50, 100, 200, 500, 1000); nothing is extrapolated. "every N": HALP is already cheaper at N = 1. "never up to 1000": CFRG stayed cheaper at every measured N.

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| prove time | N ≳ 79 | N ≳ 962 |
| verify time | N ≳ 12 | N ≳ 98 |
| login size (HALP as measured) | N ≳ 63 | N ≳ 63 |
| login size (HALP in binary) | N ≳ 14 | N ≳ 14 |
| issuance time | N ≳ 2 | N ≳ 21 |

Times are library-bound: CFRG and HALP Leg A and D-link run on noble (JavaScript), HALP Groth16 on snarkjs
(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not
library-bound.
