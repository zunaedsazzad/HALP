# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP

Generated 2026-12-26T09:28:51.996Z by `wallet-sdk/bench-nym.mjs`. 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1, governor powersave, load 2.39 → 2.05. Medians of 15 logins (p95 and raw values in bench-nym.json).

## HALP (does not depend on N)

| | Prove (ms) | Verify (ms) | Issue (ms) | Login bytes |
|---|---|---|---|---|
| one core | 1784 | 112 | 122 | 3,841 (2,640 in binary) |
| all cores (12 snarkjs threads) | 497 | 109 | 124 | same |

## CFRG, one core

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |
|---|---|---|---|---|---|---|---|
| 1 | 102 | 54.7 | 60.7 | 50.3 | 105 | 72.1 | 648 |
| 10 | 153 | 61.4 | 78.9 | 53.8 | 193 | 94.5 | 936 |
| 50 | 386 | 92.9 | 160 | 69.0 | 584 | 157 | 2,216 |
| 100 | 674 | 126 | 260 | 85.6 | 1076 | 226 | 3,816 |
| 200 | 1251 | 183 | 460 | 115 | 2064 | 342 | 7,016 |
| 500 | 3002 | 349 | 1070 | 191 | 5031 | 663 | 16,616 |
| 1000 | 5934 | 559 | 2090 | 301 | 10019 | 1092 | 32,616 |

## Where HALP becomes cheaper than CFRG (one core)

Read between neighbouring measured N (1, 10, 50, 100, 200, 500, 1000); nothing is extrapolated. "every N": HALP is already cheaper at N = 1. "never up to 1000": CFRG stayed cheaper at every measured N.

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| prove time | N ≳ 290 | never up to 1000 |
| verify time | N ≳ 22 | N ≳ 188 |
| login size (HALP as measured) | N ≳ 101 | N ≳ 101 |
| login size (HALP in binary) | N ≳ 63 | N ≳ 63 |
| issuance time | N ≳ 2 | N ≳ 22 |

Times are library-bound: CFRG and HALP Legs A and C run on noble (JavaScript), HALP Leg B on snarkjs
(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not
library-bound.
