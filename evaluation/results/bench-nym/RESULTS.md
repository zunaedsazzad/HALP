# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP

Generated 2026-12-28T01:06:26.989Z by `wallet-sdk/bench-nym.mjs`. 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1, governor powersave, load 5.77 → 2.81. Medians of 15 logins after one warm-up; p05–p95 in brackets for HALP (raw values in bench-nym.json).

## HALP (does not depend on N)

| | Prove (ms) | Verify (ms) | Verify incl. parse (ms) | Issue (ms) | Login bytes |
|---|---|---|---|---|---|
| one core | 546 [529–564] | 85.8 [78.6–93.2] | 96.8 [89.1–104] | 122 | 2,653 (1,136 in binary) |
| all cores (12 snarkjs threads) | 216 [211–228] | 79.7 [77.9–87.6] | 91.2 [89.5–107] | 120 | same |

## CFRG, one core

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |
|---|---|---|---|---|---|---|---|
| 1 | 99.4 | 53.8 | 59.4 | 49.4 | 101 | 71.3 | 648 |
| 10 | 151 | 60.4 | 77.1 | 53.1 | 188 | 94.9 | 936 |
| 50 | 378 | 90.9 | 156 | 67.9 | 577 | 154 | 2,216 |
| 100 | 659 | 122 | 254 | 83.4 | 1054 | 218 | 3,816 |
| 200 | 1232 | 179 | 452 | 112 | 2015 | 334 | 7,016 |
| 500 | 2936 | 339 | 1042 | 185 | 4914 | 641 | 16,616 |
| 1000 | 5805 | 545 | 2037 | 295 | 9735 | 1064 | 32,616 |

## Where HALP becomes cheaper than CFRG (one core)

Read between neighbouring measured N (1, 10, 50, 100, 200, 500, 1000); nothing is extrapolated. "every N": HALP is already cheaper at N = 1. "never up to 1000": CFRG stayed cheaper at every measured N.

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| prove time | N ≳ 79 | never up to 1000 |
| verify time | N ≳ 13 | N ≳ 107 |
| login size (HALP as measured) | N ≳ 63 | N ≳ 63 |
| login size (HALP in binary) | N ≳ 14 | N ≳ 14 |
| issuance time | N ≳ 2 | N ≳ 23 |

Times are library-bound: CFRG and HALP Leg A and D-link run on noble (JavaScript), HALP Groth16 on snarkjs
(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not
library-bound.
