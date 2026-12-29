# HALP evaluation results

Generated 2026-12-27T21:04:27.039Z by `wallet-sdk/gen-paper-tables.mjs` from `evaluation/results`.
Machine: 12th Gen Intel(R) Core(TM) i5-1235U, 12 logical CPUs, 15.3 GiB, Node v22.22.1, governor powersave; one-core runs pinned to CPU 2 with single-threaded snarkjs.
Correctness gate: test suite — files passed: 33  failed: 0; ✓ lines: 432; e2e rejection cases 22/22 rejected, daily-ID cases 9/9 passed.
Times are library-bound: Leg A, the D-link and CFRG run on noble (JavaScript), Groth16 on snarkjs (WebAssembly). Sizes are not library-bound.

## One login, by part (median [p05–p95] of 15 logins after one warm-up; ms)

| Step | One core | 12 snarkjs threads |
|---|---|---|
| Wallet: Leg A + D-link | 97.1 [89.1–102] | 91.2 [90.0–104] |
| Wallet: circuit witness | 31.3 [30.6–35.0] | 23.0 [21.5–29.9] |
| Wallet: Groth16 prove | 405 [395–421] | 90.9 [86.6–102] |
| Wallet: self-check of the proof (G-15) | 20.4 [9.85–25.9] | 10.8 [9.73–13.0] |
| **Wallet total (proveAuth, wall clock)** | 550 [530–564] | 219 [211–242] |
| Website: parse the package | 10.5 [10.3–11.2] | 11.3 [10.8–15.5] |
| Website: context + Leg A + D-link | 72.5 [67.5–81.0] | 69.7 [68.8–75.8] |
| Website: committed-input Groth16 | 11.6 [9.92–20.6] | 10.9 [8.75–12.4] |
| **Website total (verifyLogin, wall clock, without parse)** | 85.6 [77.7–95.1] | 81.1 [78.1–87.0] |
| Issuance, wallet + issuer (once per credential) | 121 [119–131] | 121 [119–134] |

Credential with 10 signed messages, 1 shown. Network and the ban lookup are not included.

## Daily ID against permanent ID (same runs, alternating; ms)

| Step | Permanent, one core | Daily, one core | Permanent, 12 threads | Daily, 12 threads |
|---|---|---|---|---|
| Wallet proveAuth | 550 [530–564] | 552 [541–576] | 219 [211–242] | 218 [208–254] |
| Wallet prepare (loginTarget, P, Nf) | 1.75 [0.80–5.49] | 3.66 [1.37–4.23] | 1.16 [0.92–1.89] | 1.58 [1.33–2.41] |
| Website verifyLogin | 85.6 [77.7–95.1] | 82.7 [78.5–92.1] | 81.1 [78.1–87.0] | 79.7 [77.9–90.8] |
| Website expected hash | 0.17 [0.13–0.25] | 0.53 [0.49–3.93] | 0.19 [0.16–0.50] | 0.58 [0.50–1.03] |

## Login size and the files each party holds (bytes)

| Item | Bytes |
|---|---|
| Leg A (BBS+ proof, ms hidden) | 656 |
| Groth16 proof A, B, C' (compressed) | 192 |
| D-link: D, T_D, z_v | 128 |
| Public values P, Nf, domainHash, sessionNonce, ch | 160 |
| **Login, binary** | 1,136 |
| Login as sent (JSON) | 2,653 |
| Wallet: proving key (zkey) | 785,986 |
| Wallet: witness generator (wasm) | 2,165,108 |
| Website: verification key with δ1 (JSON) | 5,942 |

Circuit: 1,125 constraints, 6 public inputs, bls12381. Login size = 848 + 32·(hidden messages) B.

## The website's checks alone, one core (median [p05–p95] of 50 checks of one login; ms)

| Check | Time |
|---|---|
| parseAuthPackage | 10.8 [10.0–12.2] |
| context + Leg A + D-link | 71.0 [67.7–75.6] |
| committed-input Groth16 | 10.5 [9.98–12.7] |
| **verifyLogin (wall clock)** | 81.4 [77.7–88.9] |

## Login cost against the credential, one core (median [p05–p95] of 10; each with a new credential; ms)

| Signed messages L | Shown | Issue | Wallet prove | Website verify | Login B (binary) |
|---|---|---|---|---|---|
| 8 | 1 | 113 [106–134] | 538 [510–569] | 80.1 [74.7–127] | 1,072 |
| 10 | 1 | 122 [117–138] | 555 [531–564] | 84.9 [79.3–96.2] | 1,136 |
| 16 | 1 | 163 [154–180] | 604 [585–671] | 110 [98.3–154] | 1,328 |
| 32 | 1 | 252 [243–285] | 675 [655–705] | 145 [141–188] | 1,840 |
| 64 | 1 | 435 [420–449] | 861 [835–883] | 238 [233–243] | 2,864 |
| 128 | 1 | 822 [798–850] | 1243 [1222–1291] | 434 [431–510] | 4,912 |
| 32 | 1 | 249 [238–296] | 690 [664–700] | 150 [141–175] | 1,840 |
| 32 | 2 | 252 [239–271] | 684 [671–705] | 151 [143–164] | 1,808 |
| 32 | 4 | 255 [243–319] | 676 [654–743] | 148 [141–166] | 1,744 |
| 32 | 8 | 248 [242–277] | 659 [637–701] | 149 [142–164] | 1,616 |
| 32 | 16 | 249 [246–287] | 639 [628–669] | 148 [146–154] | 1,360 |
| 32 | 24 | 246 [240–267] | 619 [592–643] | 148 [141–154] | 1,104 |
| 32 | 31 | 238 [236–258] | 585 [568–594] | 150 [144–154] | 880 |

First rows: L grows, 1 shown. Last rows: L = 32, more shown. The Groth16 part does not depend on the credential.

## CFRG BBS per-verifier pseudonyms (draft -05) against HALP, one core (median; ms, bytes)

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue msm | Login (B) |
|---|---|---|---|---|---|---|
| 1 | 99.7 | 55.2 | 59.6 | 50.7 | 73.0 | 648 |
| 10 | 151 | 62.3 | 77.8 | 54.6 | 95.7 | 936 |
| 50 | 380 | 94.2 | 157 | 69.8 | 159 | 2,216 |
| 100 | 665 | 127 | 256 | 86.1 | 224 | 3,816 |
| 200 | 1235 | 187 | 453 | 116 | 345 | 7,016 |
| 500 | 2955 | 352 | 1054 | 191 | 673 | 16,616 |
| 1000 | 6269 | 564 | 2115 | 304 | 1107 | 32,616 |
| 2000 | — | 993 | — | 516 | 2018 | 64,616 |
| 3000 | — | 1395 | — | 718 | 2818 | 96,616 |
| 5000 | — | 2037 | — | 1034 | 4038 | 160,616 |
| **HALP, any N** | 550 |  | 85.6 |  | 121 | 1,136 (JSON 2,653) |

"repo" = wallet-sdk/src/bbs-pseudonym.ts as it is (one point at a time); "msm" = the same code with Pippenger multi-exponentiation (faster for CFRG). N above 1000: msm only (repo cap).

## Where HALP becomes cheaper than CFRG (one core)

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| Wallet prove time | N ≈ 79 | N ≈ 962 |
| Website verify time | N ≈ 12 | N ≈ 98 |
| Login size, HALP binary | N ≈ 14 | N ≈ 14 |
| Login size, HALP JSON | N ≈ 63 | N ≈ 63 |
| Issuance time | N ≈ 2 | N ≈ 21 |

## IDs per site and day: HALP against CFRG msm, one core (median)

| Scheme | N | Prove (ms) | Verify (ms) | Login | Issuances a year |
|---|---|---|---|---|---|
| HALP, daily IDs, any number of sites | — | 552 | 82.7 | 1,136 B | 1 |
| CFRG, one credential a year, 3 sites | 1,095 | 643 | 342 | 35.7 KB | 1 |
| CFRG, one credential a year, 10 sites | 3,650 | 1586 | 813 | 117.4 KB | 1 |
| CFRG, one credential a year, 12 sites | 4,380 | 1829 | 933 | 140.8 KB | 1 |
| CFRG, new credential every month, 3 sites | 93 | 117 | 80.8 | 3,592 B | 12 |
| CFRG, new credential every month, 10 sites | 310 | 242 | 143 | 10.5 KB | 12 |
| CFRG, new credential every month, 12 sites | 372 | 268 | 156 | 12.5 KB | 12 |

N counts sites × days a credential must cover (365 or 31 days).
