# HALP results only

HALP's own measurements, with no comparison to other systems (those are in `RESULTS.md`). Generated 2026-12-28T20:39:28.692Z by `wallet-sdk/gen-paper-tables.mjs` from `evaluation/results`.
Machine: 12th Gen Intel(R) Core(TM) i5-1235U, 12 logical CPUs, 15.3 GiB, Node v22.22.1, governor powersave; one-core runs pinned to CPU 2 with single-threaded snarkjs.
Correctness gate: test suite — files passed: 33  failed: 0; ✓ lines: 432; e2e rejection cases 22/22 rejected, daily-ID cases 9/9 passed.
Times are library-bound: Leg A and the D-link run on noble (JavaScript), Groth16 on snarkjs (WebAssembly). Sizes are not library-bound.

## Headline (median)

| Measure | One core | 12 snarkjs threads |
|---|---|---|
| Wallet proves a login (proveAuth) | 546 ms | 216 ms |
| Website checks a login (verifyLogin, without parse) | 85.8 ms | 79.7 ms |
| Website checks alone, 50 runs | 77.6 ms | — |
| Issuance, once per credential (10 signed messages, ms included) | 122 ms | 120 ms |
| Daily ID: prove / verify | 550 / 80.8 ms | 215 / 79.8 ms |
| Login size | 1,136 B binary, 2,653 B JSON | same |
| Circuit | 1,125 constraints, 6 public inputs, bls12381 | same |

Cost does not depend on the number of websites or days. Each extra signed message adds about 5.79 ms to issuance, 5.74 ms to proving, 2.83 ms to checking and 32 B to the login if it stays hidden (straight line from L = 8 to 128); all of it is in Leg A (BBS+).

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
