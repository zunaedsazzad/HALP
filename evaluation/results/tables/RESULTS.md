# HALP evaluation results

Generated 2026-12-28T20:39:28.691Z by `wallet-sdk/gen-paper-tables.mjs` from `evaluation/results`.
Machine: 12th Gen Intel(R) Core(TM) i5-1235U, 12 logical CPUs, 15.3 GiB, Node v22.22.1, governor powersave; one-core runs pinned to CPU 2 with single-threaded snarkjs.
Correctness gate: test suite — files passed: 33  failed: 0; ✓ lines: 432; e2e rejection cases 22/22 rejected, daily-ID cases 9/9 passed.
Times are library-bound: Leg A, the D-link and CFRG run on noble (JavaScript), Groth16 on snarkjs (WebAssembly), FAB and zk-promises in Rust (arkworks) or, as "same-stack", on snarkjs. Sizes are not library-bound.

## One login, by part (median [p05–p95] of 15 logins after one warm-up; ms)

| Step | One core | 12 snarkjs threads |
|---|---|---|
| Wallet: Leg A + D-link | 97.5 [89.4–106] | 90.3 [89.5–93.4] |
| Wallet: circuit witness | 31.2 [30.3–33.7] | 22.2 [21.1–26.0] |
| Wallet: Groth16 prove | 397 [393–417] | 89.8 [88.4–103] |
| Wallet: self-check of the proof (G-15) | 21.1 [9.93–25.6] | 10.4 [8.57–12.8] |
| **Wallet total (proveAuth, wall clock)** | 546 [529–564] | 216 [211–228] |
| Website: parse the package | 10.6 [10.3–10.9] | 11.7 [11.0–21.0] |
| Website: context + Leg A + D-link | 73.1 [68.4–79.7] | 69.9 [69.1–76.0] |
| Website: committed-input Groth16 | 10.5 [9.81–22.4] | 9.44 [8.68–12.6] |
| **Website total (verifyLogin, wall clock, without parse)** | 85.8 [78.6–93.2] | 79.7 [77.9–87.6] |
| Issuance, wallet + issuer (once per credential) | 122 [121–126] | 120 [118–130] |

Credential with 10 signed messages, 1 shown. Network and the ban lookup are not included.

## Daily ID against permanent ID (same runs, alternating; ms)

| Step | Permanent, one core | Daily, one core | Permanent, 12 threads | Daily, 12 threads |
|---|---|---|---|---|
| Wallet proveAuth | 546 [529–564] | 550 [532–603] | 216 [211–228] | 215 [209–232] |
| Wallet prepare (loginTarget, P, Nf) | 2.42 [0.80–6.17] | 3.54 [1.18–3.87] | 1.00 [0.90–1.64] | 1.44 [1.31–1.96] |
| Website verifyLogin | 85.8 [78.6–93.2] | 80.8 [79.1–93.7] | 79.7 [77.9–87.6] | 79.8 [78.2–98.8] |
| Website expected hash | 0.18 [0.14–0.25] | 0.52 [0.48–4.00] | 0.18 [0.16–0.46] | 0.56 [0.52–0.85] |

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
| parseAuthPackage | 10.7 [10.4–11.8] |
| context + Leg A + D-link | 67.2 [66.3–72.2] |
| committed-input Groth16 | 10.1 [9.92–12.8] |
| **verifyLogin (wall clock)** | 77.6 [76.2–83.5] |

## Login cost against the credential, one core (median [p05–p95] of 10; each with a new credential; ms)

| Signed messages L | Shown | Issue | Wallet prove | Website verify | Login B (binary) |
|---|---|---|---|---|---|
| 8 | 1 | 108 [104–117] | 520 [508–531] | 75.6 [73.0–87.2] | 1,072 |
| 10 | 1 | 118 [115–120] | 539 [527–555] | 80.6 [78.8–95.0] | 1,136 |
| 16 | 1 | 153 [151–158] | 571 [564–578] | 100 [95.2–114] | 1,328 |
| 32 | 1 | 243 [238–246] | 665 [654–678] | 146 [142–161] | 1,840 |
| 64 | 1 | 427 [425–440] | 845 [839–931] | 238 [233–261] | 2,864 |
| 128 | 1 | 803 [791–814] | 1209 [1201–1218] | 415 [411–432] | 4,912 |
| 32 | 1 | 243 [238–246] | 665 [650–679] | 146 [142–153] | 1,840 |
| 32 | 2 | 243 [240–260] | 662 [647–753] | 146 [142–165] | 1,808 |
| 32 | 4 | 244 [240–248] | 661 [655–666] | 144 [142–147] | 1,744 |
| 32 | 8 | 245 [242–257] | 648 [636–659] | 143 [142–147] | 1,616 |
| 32 | 16 | 240 [238–244] | 624 [616–647] | 145 [142–147] | 1,360 |
| 32 | 24 | 240 [238–249] | 603 [588–614] | 146 [144–149] | 1,104 |
| 32 | 31 | 240 [237–281] | 584 [572–631] | 150 [145–167] | 880 |

First rows: L grows, 1 shown. Last rows: L = 32, more shown. The Groth16 part does not depend on the credential.

## CFRG BBS per-verifier pseudonyms (draft -05) against HALP, one core (median; ms, bytes)

| N | Prove repo | Prove msm | Verify repo | Verify msm | Issue msm | Login (B) |
|---|---|---|---|---|---|---|
| 1 | 99.4 | 53.8 | 59.4 | 49.4 | 71.3 | 648 |
| 10 | 151 | 60.4 | 77.1 | 53.1 | 94.9 | 936 |
| 50 | 378 | 90.9 | 156 | 67.9 | 154 | 2,216 |
| 100 | 659 | 122 | 254 | 83.4 | 218 | 3,816 |
| 200 | 1232 | 179 | 452 | 112 | 334 | 7,016 |
| 500 | 2936 | 339 | 1042 | 185 | 641 | 16,616 |
| 1000 | 5805 | 545 | 2037 | 295 | 1064 | 32,616 |
| 2000 | — | 963 | — | 503 | 1904 | 64,616 |
| 3000 | — | 1392 | — | 719 | 2774 | 96,616 |
| 5000 | — | 2034 | — | 1039 | 4036 | 160,616 |
| **HALP, any N** | 546 |  | 85.8 |  | 122 | 1,136 (JSON 2,653) |

"repo" = wallet-sdk/src/bbs-pseudonym.ts as it is (one point at a time); "msm" = the same code with Pippenger multi-exponentiation (faster for CFRG). N above 1000: msm only (repo cap).

## Where HALP becomes cheaper than CFRG (one core)

| Measure | against CFRG repo | against CFRG msm |
|---|---|---|
| Wallet prove time | N ≈ 79 | N ≈ 1,003 |
| Website verify time | N ≈ 13 | N ≈ 107 |
| Login size, HALP binary | N ≈ 14 | N ≈ 14 |
| Login size, HALP JSON | N ≈ 63 | N ≈ 63 |
| Issuance time | N ≈ 2 | N ≈ 23 |

## IDs per site and day: HALP against CFRG msm, one core (median)

| Scheme | N | Prove (ms) | Verify (ms) | Login | Issuances a year |
|---|---|---|---|---|---|
| HALP, daily IDs, any number of sites | — | 550 | 80.8 | 1,136 B | 1 |
| CFRG, one credential a year, 3 sites | 1,095 | 647 | 345 | 35.7 KB | 1 |
| CFRG, one credential a year, 10 sites | 3,650 | 1601 | 821 | 117.4 KB | 1 |
| CFRG, one credential a year, 12 sites | 4,380 | 1840 | 940 | 140.8 KB | 1 |
| CFRG, new credential every month, 3 sites | 93 | 118 | 81.4 | 3,592 B | 12 |
| CFRG, new credential every month, 10 sites | 310 | 245 | 144 | 10.5 KB | 12 |
| CFRG, new credential every month, 12 sites | 372 | 272 | 158 | 12.5 KB | 12 |

N counts sites × days a credential must cover (365 or 31 days).

## One login for the same job: HALP, CFRG and FAB without trusted realms (R = 0), one core (median; ms, bytes)

| System | Code | Prove | Verify incl. parse | Issue | Login (B) | Constraints | Proving key |
|---|---|---|---|---|---|---|---|
| **HALP** | JS + WASM | 546 | 96.8 | 122 | 1,136 | 1,125 | 0.79 MB |
| FAB same-stack | JS + WASM | 1029 | 14.3 | — | 224 | 4,090 | 2.88 MB |
| CFRG msm, N = 1 | JS | 53.8 | 49.4 | 71.3 | 648 | — | — |
| CFRG msm, N = 100 | JS | 122 | 83.4 | 218 | 3,816 | — | — |
| CFRG msm, N = 1,000 | JS | 545 | 295 | 1064 | 32,616 | — | — |
| FAB published | Rust | 527 | 3.07 | 0.85 | 496 | 7,766 | 4.28 MB |
| FAB tuned | Rust | 489 | 2.03 | 0.83 | 224 | 7,766 | 4.28 MB |
| FAB corrected | Rust | 473 | 2.02 | 0.83 | 224 | 7,766 | 4.28 MB |

Compare FAB same-stack with HALP and CFRG; the Rust rows also contain the difference between Rust and JavaScript. CFRG decodes the proof inside its verify. HALP shows one attribute and binds a challenge; FAB does neither. FAB issuance is one hash and one Schnorr signature. "published" sends uncompressed proofs.

## FAB by number of trusted realms R, lists of up to 2^20 entries, one core (median; ms, bytes)

| R | Prove same-stack | Prove Rust published | Prove Rust corrected | Verify same-stack | Verify Rust published | Verify Rust corrected | Login (B) |
|---|---|---|---|---|---|---|---|
| 0 | 1029 | 527 | 473 | 14.3 | 3.07 | 2.02 | 224 |
| 1 | 2559 | 873 | 850 | 29.6 | 5.98 | 3.68 | 416 |
| 2 | 4115 | 1218 | 1229 | 34.6 | 8.90 | 4.42 | 608 |
| 5 | 8771 | 2258 | 2360 | 59.8 | 17.6 | 6.08 | 1,184 |
| 10 | 16561 | 3988 | 4253 | 79.3 | 32.1 | 9.12 | 2,144 |
| 20 | 31979 | 7450 | 8010 | 144 | 61.1 | 14.9 | 4,064 |
| 100 | — | 35287 | 38315 | — | 292 | 60.7 | 19,424 |
| **HALP (no trusted realms)** | 546 |  |  | 96.8 |  |  | 1,136 |

HALP does not check bans at other sites: for R ≥ 1 FAB does more than HALP. Verify includes parsing; same-stack and corrected check all proofs in one batch. 15 logins per point, 5 for R = 10 and 20, 2 for R = 100. Same-stack: measured up to R = 20.

## Number of trusted realms from which a FAB login costs more than a HALP login (one core)

| Measure | FAB same-stack | FAB Rust published | FAB Rust corrected |
|---|---|---|---|
| Wallet prove time | every R | R ≥ 1 | R ≥ 1 |
| Website verify time, incl. parse | R ≥ 13 | R ≥ 33 | not up to R = 100 |
| Login size, binary | R ≥ 5 | R ≥ 2 | R ≥ 5 |

HALP does not check bans at other sites: for R ≥ 1 FAB does more than HALP. HALP is JavaScript and WebAssembly in all columns. "published" sends uncompressed proofs.

## FAB: one proof for one trusted realm, by list capacity 2^d, one core (median; ms)

| d | Constraints Rust published | Constraints Rust corrected | Constraints same-stack | Prove Rust published | Prove Rust corrected | Prove same-stack |
|---|---|---|---|---|---|---|
| 10 | 2,266 | 5,100 | 4,063 | 247 | 284 | 931 |
| 16 | 3,250 | 6,084 | 5,047 | 307 | 339 | 1394 |
| 20 | 3,906 | 6,740 | 5,703 | 347 | 376 | 1543 |
| 26 | 4,890 | 7,724 | 6,687 | 457 | 431 | 1767 |
| 30 | 5,546 | 8,380 | 7,343 | 496 | 558 | 1899 |

Same-stack: login with R = 1 minus login with R = 0. The published circuit does not enforce its range check, so it is smaller than a working one.

## FAB corrected: a trusted realm whose list has entries (R = 1, d = 20), one core

| Entries | Realm state the user downloads | Find path (ms) | Prove (ms) |
|---|---|---|---|
| 0 | 1,705 B | 0.05 | 850 |
| 1,024 | 166.5 KB | 0.06 | 850 |
| 4,096 | 661.1 KB | 0.09 | 849 |
| 16,384 | 2639.5 KB | 0.20 | 850 |

In the published code the user fetches the whole state of every trusted realm. A HALP wallet fetches nothing; the website looks the ID up.

## FAB Rust and HALP on one core and on 12 threads (median prove time; ms)

| System | One core | 12 threads |
|---|---|---|
| HALP | 546 | 216 |
| FAB published, R = 0 | 527 | 175 |
| FAB published, R = 5 | 2258 | 713 |
| FAB tuned, R = 0 | 489 | 149 |
| FAB tuned, R = 5 | 2131 | 653 |
| FAB corrected, R = 0 | 473 | 145 |
| FAB corrected, R = 5 | 2360 | 733 |

## HALP login against the steps of zk-promises, one core (median; ms, bytes)

| Step | Constraints | Prove same-stack | Prove Rust published | Prove Rust tuned | Verify same-stack | Verify Rust | Message (B) | Proving key |
|---|---|---|---|---|---|---|---|---|
| **HALP, whole login** | 1,125 | 546 | — | — | 96.8 | — | 1,136 | 0.79 MB |
| zk-promises, show without callbacks, central | 16,749 | 4167 | 1081 | 1034 | 13.9 | 1.95 | 384 | 10.60 MB |
| zk-promises, show, central | 26,403 | 4799 | 1280 | 1262 | 14.7 | 2.26 | 640 | 14.59 MB |
| zk-promises, show, tree 2^32 | 27,520 | 5767 | 1518 | 1434 | 14.5 | 2.11 | 608 | 15.38 MB |
| zk-promises, scan one callback, central | 49,265 | 8044 | 2183 | 2069 | 15.1 | 2.41 | 480 | 27.36 MB |
| zk-promises, scan one callback, tree 2^32 | 53,278 | 9847 | 2568 | 2458 | 14.1 | 2.06 | 384 | 29.67 MB |

The two systems do different jobs: a zk-promises step is unlinkable even at the same website and carries reputation and rate-limit state; a HALP login shows a stable ID and attributes of an issuer credential. Same-stack counts only Groth16 for zk-promises (no witness, no hashing), its best case; HALP is the whole login. Verify includes parsing. Message = proof and all public values at 32 B each. 9 runs in Rust, 9 (show) and 5 (scan) on snarkjs. HALP measured again in the same session: prove 557 ms, verify 87.6 ms.

## The SNARK alone, both systems on both provers (median Groth16 proving time; ms)

| Circuit | Constraints | snarkjs, one core | snarkjs, 12 threads | Rust, one core | Rust, 12 threads |
|---|---|---|---|---|---|
| **HALP** | 1,125 | 389 | 93.8 | 98.5 | 34.7 |
| zk-promises, show without callbacks, central | 16,749 | 4167 | 875 | 1034 | 286 |
| zk-promises, show, central | 26,403 | 4799 | 1014 | 1262 | 339 |
| zk-promises, show, tree 2^32 | 27,520 | 5767 | 1221 | 1434 | 383 |
| zk-promises, scan one callback, central | 49,265 | 8044 | 1744 | 2069 | 603 |
| zk-promises, scan one callback, tree 2^32 | 53,278 | 9847 | 2242 | 2458 | 683 |

HALP outside the SNARK: Leg A and the D-link, JavaScript only (first table). Rust (tuned) includes building the constraint system.

## zk-promises in Rust by bulletin board (median proving time; ms)

| Board | Show: constraints | published, one core | tuned, one core | published, 12 threads | tuned, 12 threads | Scan: constraints | published, one core | tuned, one core | published, 12 threads | tuned, 12 threads |
|---|---|---|---|---|---|---|---|---|---|---|
| central (signatures) | 26,403 | 1280 | 1262 | 371 | 339 | 49,265 | 2183 | 2069 | 646 | 603 |
| tree 2^16 | 23,152 | 1250 | 1204 | 347 | 329 | 44,542 | 2116 | 2025 | 601 | 569 |
| tree 2^32 | 27,520 | 1518 | 1434 | 414 | 383 | 53,278 | 2568 | 2458 | 734 | 683 |
| tree 2^64 | 36,256 | 2364 | 2293 | 660 | 612 | 70,750 | 4172 | 3977 | 1152 | 1078 |

"tuned" computes the Poseidon constants once instead of for every hash; the constraints are the same. Verify, one core: 3.07 ms as in the authors' benchmark, 2.01 ms with a prepared key. The central server also signs each new object: 0.12 ms.

## zk-promises: scanning n open callbacks in one proof, central board, Rust tuned (median; ms)

| n | Constraints | Prove, one core | per callback | Prove, 12 threads | per callback | Proving key |
|---|---|---|---|---|---|---|
| 1 | 49,265 | 2069 | 2069 | 603 | 603 | 27.36 MB |
| 2 | 82,670 | 3272 | 1636 | 971 | 485 | 47.57 MB |
| 4 | 150,010 | 5970 | 1492 | 1786 | 447 | 88.23 MB |
| 8 | 284,690 | 10435 | 1304 | 3251 | 406 | 169.55 MB |
| 16 | 554,050 | 19747 | 1234 | 6357 | 397 | 332.20 MB |

3 runs for n ≥ 8.

## Wallet proving time for a day with p actions at one website, one core (computed from the medians above)

| p | HALP, one login a day | HALP, one login per action | zk-promises, scans one by one | zk-promises, scans in batches of 16 |
|---|---|---|---|---|
| 1 | 0.5 s | 0.5 s | 5.4 s | 3.7 s |
| 5 | 0.5 s | 2.7 s | 27.0 s | 18.7 s |
| 10 | 0.5 s | 5.5 s | 54.0 s | 37.3 s |
| 50 | 0.5 s | 27.3 s | 270.0 s | 186.5 s |

HALP in JavaScript, zk-promises in Rust (tuned, central board). zk-promises: p shows, and 2p callbacks scanned once each (the code makes a ban and a reputation callback per action). Batch column: average cost per callback at n = 16; a batch that is not full costs as much as a full one. The two systems do different jobs: a zk-promises step is unlinkable even at the same website and carries reputation and rate-limit state; a HALP login shows a stable ID and attributes of an issuer credential.
