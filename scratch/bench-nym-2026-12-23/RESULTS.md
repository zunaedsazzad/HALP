# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP

Generated 2026-12-22T21:46:00.332Z by `wallet-sdk/bench-nym.mjs`. 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1, governor powersave, load 3.15 → 2.91. Medians of 15 logins (p95 and raw values in bench-nym.json).

## HALP (does not depend on N)

| | Prove (ms) | Verify (ms) | Issue (ms) | Login bytes |
|---|---|---|---|---|
| one core | 4703 | 111 | 122 | 3,922 (2,672 in binary) |
| all cores (12 snarkjs threads) | 1082 | 107 | 122 | same |

## CFRG, one core

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |
|---|---|---|---|---|---|---|---|
| 1 | 102 | 54.5 | 60.8 | 50.1 | 101 | 72.1 | 648 |
| 10 | 153 | 60.6 | 78.2 | 53.0 | 190 | 93.3 | 936 |
| 50 | 396 | 91.7 | 161 | 68.7 | 574 | 155 | 2,216 |
| 100 | 677 | 123 | 263 | 85.4 | 1051 | 222 | 3,816 |
| 200 | 1316 | 182 | 476 | 114 | 2111 | 338 | 7,016 |
| 500 | 2944 | 339 | 1038 | 186 | 5066 | 648 | 16,616 |
| 1000 | 5824 | 556 | 2041 | 300 | 10077 | 1097 | 32,616 |

## Where HALP becomes cheaper than CFRG (one core)

Read between neighbouring measured N (1, 10, 50, 100, 200, 500, 1000); nothing is extrapolated. "every N": HALP is already cheaper at N = 1. "never up to 1000": CFRG stayed cheaper at every measured N.

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| prove time | N ≳ 805 | never up to 1000 |
| verify time | N ≳ 22 | N ≳ 187 |
| login size (HALP as measured) | N ≳ 103 | N ≳ 103 |
| login size (HALP in binary) | N ≳ 63 | N ≳ 63 |
| issuance time | N ≳ 2 | N ≳ 24 |

Times are library-bound: CFRG and HALP Legs A and C run on noble (JavaScript), HALP Leg B on snarkjs
(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not
library-bound.
