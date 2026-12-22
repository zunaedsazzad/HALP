# CFRG BBS per-verifier pseudonyms (draft -05) vs HALP

Generated 2026-12-22T22:26:12.681Z by `wallet-sdk/bench-nym.mjs`. 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1, governor powersave, load 1.59 → 2.94. Medians of 15 logins (p95 and raw values in bench-nym.json).

## HALP (does not depend on N)

| | Prove (ms) | Verify (ms) | Issue (ms) | Login bytes |
|---|---|---|---|---|
| one core | 1814 | 116 | 122 | 3,841 (2,640 in binary) |
| all cores (12 snarkjs threads) | 535 | 120 | 131 | same |

## CFRG, one core

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue repo | Issue msm | Login bytes |
|---|---|---|---|---|---|---|---|
| 1 | 100 | 54.0 | 60.2 | 49.8 | 102 | 74.5 | 648 |
| 10 | 154 | 60.7 | 78.7 | 53.5 | 193 | 93.5 | 936 |
| 50 | 387 | 92.1 | 159 | 68.4 | 582 | 155 | 2,216 |
| 100 | 663 | 124 | 253 | 84.7 | 1068 | 218 | 3,816 |
| 200 | 1234 | 182 | 450 | 113 | 2002 | 337 | 7,016 |
| 500 | 2933 | 341 | 1036 | 187 | 4851 | 649 | 16,616 |
| 1000 | 5777 | 552 | 2013 | 297 | 9651 | 1075 | 32,616 |

## Where HALP becomes cheaper than CFRG (one core)

Read between neighbouring measured N (1, 10, 50, 100, 200, 500, 1000); nothing is extrapolated. "every N": HALP is already cheaper at N = 1. "never up to 1000": CFRG stayed cheaper at every measured N.

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| prove time | N ≳ 301 | never up to 1000 |
| verify time | N ≳ 24 | N ≳ 208 |
| login size (HALP as measured) | N ≳ 101 | N ≳ 101 |
| login size (HALP in binary) | N ≳ 63 | N ≳ 63 |
| issuance time | N ≳ 2 | N ≳ 23 |

Times are library-bound: CFRG and HALP Legs A and C run on noble (JavaScript), HALP Leg B on snarkjs
(WebAssembly). A native library would change both sides by factors not measured here. Sizes are not
library-bound.
