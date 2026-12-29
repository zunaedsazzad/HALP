# A1 migration: `ms` as a committed public input of Groth16 (report)

Date: 2026-12-26. Branch `a1-migration`, made from `ban-model-a` at `2c26b6a`. **Nothing is committed.**
Prompt: `docs/a1-migration-prompt.md`. Decision: `docs/leg-c-decision.md` (A1). Security argument:
`docs/leg-c-checks.md` §5.

Marks: **[M]** measured, **[R]** read in the code (file:line), **[A]** argued, **[N]** not checked.

---

## 1. What changed, in one table

| | Before (`2c26b6a`) | Now |
|---|---|---|
| Login | Leg A (BBS+) + Leg B (Groth16, opens a Jubjub commitment) + Leg C (cross-group proof, Jubjub ↔ BLS12-381) | Leg A + Leg B (Groth16 with `ms` as a **committed** public input) + the **D-link** (one Schnorr equation that shares Leg A's response for `ms`) [R: `wallet-sdk/src/auth-orchestrator.ts:233-340`] |
| Circuit | `HalpAuth(129)`: 7,288 constraints, 7 public / 2 private inputs, `Num2Bits(129)` on `ms`, Jubjub commitment `C_bj` | `HalpAuth()`: **1,125** constraints, 1,130 wires, 6 public / 0 private inputs `[pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret]`; Poseidon only [M: `test/circuit-bounds.test.mjs`; R: `circuits/halp-auth.circom:51-89`] |
| What the website receives | `C_bj`, Leg C (1,568 B), `publicSignals` | `D = ms·IC_ms + v·δ1`, `T_D`, `z_v`, Groth16 `(A, B, C' = C − v·G1)`, five public values; never `ms`, `v`, `C` or `publicSignals` [R: `auth-orchestrator.ts:370-380`; M: `test/ms-leak.test.mjs`] |
| Challenge | `HALP_AUTH_V3`, Leg C's commitment in the transcript | `HALP_AUTH_V4` ‖ `VK_SHA256_D1` (32 B) ‖ … ‖ `D` ‖ `T_D` ‖ …; `c = SHA-512(transcript) mod q`; `ch = SHA-256("HALP_SNARK_BIND_V2" ‖ transcript) mod q` [R: `auth-orchestrator.ts:189-216`] |
| Website check | Leg A, Leg C, `C_bj` = circuit commitment, snarkjs verify | Leg A → D-link `ŝ_ms·IC_ms + z_v·δ1 = T_D + c·D` → `e(A,B) = e(α1,β2)·e(IC_0 + Σx_i·IC_i + D, γ2)·e(C',δ2)` [R: `auth-orchestrator.ts:552-610`, `groth16-committed.ts:224`] |
| Key pin | `VK_SHA256` (snarkjs vk) | **`VK_SHA256_D1`** (vk + `vk_delta_1`); `VK_SHA256` alone is refused [R: `verifier-service/src/services/snark-verifier.ts:92-110`] |
| Key checks (wallet and website, fail closed) | pin, δ well-formed (PQ 1b), self-check (G-15) | also γ2 = g2, δ1 valid / non-zero / `e(δ1,g2) = e(g1,δ2)`, IC_ms ≠ 0, two δ1 readers agree [R: `groth16-committed.ts:131-215`] |
| `ms` | 128 bits | **uniform mod q (255 bits)** for new secrets; secrets stored under the 128-bit rule still log in (§6) |
| Dev key | `VK_SHA256 = 9deeab84…` | `VK_SHA256 = 75c2e5be0489245ddaca99b3fe67b1e521f7cac95feb8199db3fee871da4f34d`, **`VK_SHA256_D1 = cefd12b04904ffeed6a8407d4b837c78d48fc5c3d6f0bab053289f1a47ca59ce`** (same dev-only ptau, one contributor) [M: `circuits/build/*.sha256`] |

Verifier service order: consume the challenge → parse (a body with `publicSignals` → 400) → nonce → verify →
ban lookup [R: `verifier-service/src/services/auth-checks.ts:155, 161, 166, 173, 184, 199`].
`/proof/verify/hybrid` still answers 501 [M: `test/self-revoke.test.mjs`].

## 2. Files

**Changed (61 tracked files)**, committed later as `bb3063f`:

- Circuit and keys: `circuits/halp-auth.circom`, `circuits/scripts/{trusted-setup,export-keys}.js`; the rebuilt
  `halp-auth.r1cs`, `.sym`, `.wasm`, `halp-auth_final.zkey`, `verification_key.json`, `.sha256`,
  `setup-provenance.json` in `circuits/build/`, `wallet-sdk/circuits/` and `verifier-service/circuits/`.
- SDK: `wallet-sdk/src/{auth-orchestrator,crypto-utils,master-secret-manager,index}.ts`; comments only in
  `bbs-cfrg.ts`, `bbs-noble.ts`.
- Verifier service: `src/app.ts`, `src/routes/{auth-challenge,proof-verification,revocation}.ts`,
  `src/services/{auth-checks,snark-verifier}.ts`, `README.md`. Wallet service: `src/routes/wallet.ts` (comments).
- Scripts: `wallet-sdk/e2e-halp.mjs` (rewritten), `bench-verifier.mjs` (rewritten), `bench-nym.mjs`.
- Tests: `auth-orchestrator`, `ban-check`, `challenge-binding`, `circomlib-bls12381`, `circuit-bounds`,
  `domain-binding`, `domainhash-forgery`, `domain-origin`, `export-keys-verify`, `groth16-bls12381`,
  `login-context`, `master-secret`, `nonce-reuse-extraction`, `self-revoke`, `single-use-state`, `vk-pin`,
  `wire-format`, `zkey-query-tamper`.
- Docs: `HALP_SYSTEM_OVERVIEW.md`, `TODO.md`, `docs/{pq-claim,pq-migration-plan,defect-remediation-plan,
  implementation-record,leg-b-curve-migration,r2-identity-bound-ms}.md`; and in the untracked
  `docs/usenix-abstract-and-contributions.md` (measured numbers replace the † ones) and `docs/leg-c-decision.md`
  (a status line).

**Added:**

- `wallet-sdk/src/groth16-committed.ts`: δ1 readers, key checks, `openCommittedProver`, `loadVerifierKey`,
  `groth16VerifyCommitted`.
- `verification_key_with_delta1.json` and `.sha256` in `circuits/build/`, `wallet-sdk/circuits/`,
  `verifier-service/circuits/`. **`circuits/build/` is in `.gitignore` (line 13)**; its tracked files were
  force-added, so these two need `git add -f`. The e2e test, the benches and several tests read them from there.
- Tests: `wallet-sdk/test/committed-groth16.test.mjs`, `test/ms-leak.test.mjs`; helpers `test/lib/{a1-fixtures.mjs,
  a1-env.ts, adversary.cjs, ms-search.mjs}` (`adversary.cjs` is test-only: `proveAuth` with hooks, not in `src/`).
- `docs/a1-migration.md` (this report). Already untracked before: `docs/{a1-migration-prompt,leg-c-decision,
  leg-c-checks,usenix-abstract-and-contributions}.md`, `scratch/leg-c-{decision,checks}/`.
- Scratch (not for commit): `scratch/a1-migration/` (baseline and after runs, scripts, the old build).

**Deleted:** `wallet-sdk/src/{crossgroup-bounded,crossgroup-eq-bits,jubjub-noble}.ts`;
`wallet-sdk/test/{crossgroup-bounded.test.ts,crossgroup-eq-bits.test.ts,jubjub-noble.test.ts,legc-rational-witness.test.mjs}`.

**Not ported (paper pipeline, step 10 of `leg-c-decision.md` §7, excluded by the prompt):**
`wallet-sdk/bench-pic.js`, `bench-emit-csv.mjs`, `gen-paper-tables.mjs` still load the removed Leg C modules
and stop at start with `Cannot find module …/dist/crossgroup-bounded.js` (exit 1, nothing written; checked today with `BENCH_OUT_DIR` set to scratch) [M]. `wallet-sdk/test/investigation/phase1-defects.mjs` (historical, runs only at `1d08511`) is unchanged.

## 3. Tests

### 3.1 Counts

Same machine, same day; counted as `✓` lines per file in the suite logs
(`scratch/a1-migration/{baseline,final}/suite/`) [M].

Result: **31 files passed, 0 failed** (before: 33 passed, 0 failed); `tsc` test build clean; `npx tsc --noEmit`
clean in all four services [M]. Final run after every code edit: `scratch/a1-migration/final/suite/` (the first
after-run, `after/suite/`, gave the same counts). The two `✗` lines in its log are the expected "VK_SHA256_D1 is
required" messages of the vk-pin test's no-pin cases.

| Test file | Before | After | Note |
|---|---|---|---|
| `auth-orchestrator` | 23 | 15 | two Leg C backends ran Groups 1–6 twice; now one path (§3.2) |
| `ban-check` | 8 | 8 |  |
| `bbs-cfrg` | 31 | 31 |  |
| `bbs-cfrg-blind` | 43 | 43 |  |
| `bbs-noble` | 15 | 15 |  |
| `bbs-pseudonym` | 45 | 45 |  |
| `blind-issuance` | 7 | 7 |  |
| `challenge-binding` | 8 | 9 | ported |
| `circomlib-bls12381` | 4 | 4 |  |
| `circuit-bounds` | 9 | 10 | G-7 expectations changed (§3.2) |
| `committed-groth16` | 0 | 27 | new |
| `crossgroup-bounded` | 15 | 0 | retired (§3.2) |
| `crossgroup-eq-bits` | 12 | 0 | retired (§3.2) |
| `domain` | 10 | 10 |  |
| `domain-binding` | 11 | 11 |  |
| `domainhash-forgery` | 4 | 4 |  |
| `domain-origin` | 8 | 8 |  |
| `export-keys-verify` | 6 | 6 |  |
| `groth16-bls12381` | 8 | 10 | rewritten for the committed check |
| `issuance-policy` | 3 | 3 |  |
| `jubjub-noble` | 8 | 0 | retired (§3.2) |
| `legc-rational-witness` | 7 | 0 | retired (§3.2) |
| `login-context` | 6 | 7 | ported |
| `master-secret` | 10 | 17 | msBits rule (§6) |
| `ms-leak` | 0 | 20 | new |
| `nonce-reuse-extraction` | 4 | 4 | 52 logins (baseline 50), controls for the D-link nonces |
| `poseidon-bls12381` | 8 | 8 |  |
| `registry-domains` | 11 | 11 |  |
| `restart-persistence` | 6 | 6 |  |
| `self-revoke` | 7 | 10 | ported; HTTP ms search |
| `single-use-state` | 4 | 3 | Leg C state checks retired, one new check (§3.2) |
| `verifier-secrets` | 6 | 6 |  |
| `vk-pin` | 10 | 11 | VK_SHA256_D1 |
| `wire-format` | 5 | 5 |  |
| `zkey-query-tamper` | 4 | 4 |  |
| **Total** | **366** | **378** | 33 → 31 files |

`e2e-halp.mjs`: 18 → 22 rejection cases, all rejected; full-size and hand-written 128-bit stored secrets log in [M].


### 3.2 Retired tests

The four files the prompt allows, and the checks inside ported files that test something that no longer exists.

| Retired test | Attack it covered | Now covered by, or why the attack no longer exists |
|---|---|---|
| `crossgroup-bounded.test.ts` (15 checks) | Leg C soundness: response ranges, the ℓ_J shift (an `ms` that wraps mod ℓ_J but not mod q), tampered commitments on either curve, mixing repetitions of two proofs, transcript binding, parameter checks (λs, t, R) | The D-link: `committed-groth16.test.mjs` (D and circuit on different `ms` → groth16; another holder's D → legA; tampered D, T_D, z_v; δ1 forgery), `auth-orchestrator.test.ts`, e2e `spliceLink`, `foreignDRejected`, `aliasedMsRejected`. Ranges, the ℓ_J wrap, repetitions and parameters do not exist: the D-link is one equation in one group of order q, the order of Leg A's scalars [A: `leg-c-checks.md` §5] |
| `crossgroup-eq-bits.test.ts` (12) | The bit-decomposition Leg C backend: bit commitments, its soundness and transcript | That backend is deleted with Leg C; same D-link tests as above |
| `jubjub-noble.test.ts` (8) | Jubjub arithmetic; `G_J`, `H_J` = the circuit's `BASE_G`, `BASE_H` | The login no longer uses Jubjub. `circomlib-bls12381.test.mjs` still checks the vendored `BabyAdd` / `BabyCheck` against noble's Jubjub (4 checks, generators now hard-coded) |
| `legc-rational-witness.test.mjs` (7) | G-7: a rational witness passes bounded Leg C with ≈ 2^-8; `Num2Bits(129)` in the circuit is what stops it; `verifyAuth` fails closed without the circuit commitment | The attack needs two moduli (ℓ_J and q) so that an equality mod one is not an equality mod the other. There is one field now: Leg A, `D` and the circuit all work mod q [A]. The end-to-end effect (a second `Nf` from an `ms` other than the credential's) is refused by the D-link: e2e `aliasedMsRejected`, `committed-groth16` "the old Jubjub alias `ms + ℓ_J`" |
| `auth-orchestrator.test.ts`: the second run of Groups 1–6 for the bits backend, and 3 backend-policy checks ("verifies only under the backend it was produced for", "narrow bits proof cannot pass a full-width verifier", "bounded parameters cannot be downgraded") | Downgrade between Leg C backends or parameter sets | One path, no backends, no parameters. Analogue kept: "a proof verifies only under the pinned key it was made for (another pin → legA, another δ1 → link-D)". 23 → 15 checks |
| `single-use-state.test.ts`: "second `proveFinish` throws (k_ms,i …)", "the bit-decomposition baseline is single-use too" | G-10 for Leg C's commit/finish state | No Leg C state. The D-link's `v`, `ρ_v` live inside one `proveAuth` call and are drawn fresh at each call [R: `auth-orchestrator.ts:233-340`]; new check: "two `proveAuth` calls on one input: both verify; every commitment, response and `c` differs". Leg A's G-10 checks are kept. 4 → 3 |
| `circuit-bounds.test.mjs`: "ms = 2^129 must be rejected", "ms = ℓ_J + 5 must be rejected", "tampered commitment", "commitment to another blinding factor", `BASE_G`/`BASE_H` = `G_J`/`H_J` | G-7 / R-1: an alias of `ms` gives a second `Nf` for one credential | **Expectation changed, stated openly:** the circuit now **accepts** `ms ∈ {2^129, ℓ_J + 5, q − 1, …}`, because it has no range check by design. The same attack is refused one step later, by the D-link (e2e `aliasedMsRejected` → `link-D`). New checks: `ms + q` is reduced to `ms` (same `P`, same `Nf`), and the circuit source has no Jubjub commitment, range check or blinding factor. 9 → 10 |
| `nonce-reuse-extraction.test.ts`: controls for `k_ms,0`, `k_τ`/`k_ρ` reuse; 50 logins, 5,400 relations | Extraction of `ms` from shared nonces | Controls now for the D-link nonces (`ρ_v = ρ_ms`, `ρ_ms` reused, `(v, ρ_v)` reused): each recovers `ms`. Main run: **52** logins (raised from 40 so it is not smaller than the baseline's 50), 845 relations, 0 recovered [M]. Fewer relations because there are fewer equations per login |

The e2e test had 18 rejection cases and has 22 [M]. Renamed: `spliceLegC` → `spliceLink`,
`foreignCbjRejected` → `foreignDRejected`, `foreignPublicSignalsRejected` → `foreignGroth16Rejected`,
`aliasKeepsSameCbj` → `aliasCircuitAccepts` (a control: the circuit alone takes the alias),
`circuitRejectsAliasedMs` → `aliasedMsRejected` (now rejected by the D-link, not the circuit). New:
`wrongDelta1Refused`, `msInMessageRefused`, `cInsteadOfCPrimeRejected`, `publicSignalsInRequestRefused`.

### 3.3 Rejection reasons in the e2e run [M]

`scratch/a1-migration/after/bench/e2e-12threads/bench-results.json` (`rejectionReasons`):

| Case | Rejected by |
|---|---|
| `spliceLink`, `spliceLegA`, `foreignDRejected`, `publicValueTamper`, replay with the same id, `wrongIssuerKeyRejected` | `legA` (the transcript, which covers D, T_D and every public value, changes `c`) |
| `foreignGroth16Rejected`, `forgedDomainSnarkRejected`, `C` instead of `C'` | `groth16` |
| `wrongDomainRejected`, `forgedDomainTranscriptRejected` | `domain` |
| replay as a new record / `purposeMismatchRejected` | `context` / `purpose` |
| `aliasedMsRejected` (`ms + ℓ_J` in D and circuit) | `link-D` |
| δ1 forgery (δ1' = IC_ms): website that took δ1' on trust / website with the pinned key | **accepted** (positive control) / `link-D` |
| `ms` revealed as attribute 0 | `parse` |
| service: request that carries `publicSignals` | HTTP 400 `publicSignals` |

## 4. Measurements

Machine: i5-1235U (12 logical CPUs), Node 22.22.1, snarkjs 0.7.6, governor `powersave`; the same day,
one run at a time, with nothing else heavy running (load average 1.3–2.8 from the desktop and this session). Medians of 15 runs
after one warm-up. **In brackets: p05–p95 as the bench scripts compute them (nearest rank); with 15 runs that is
the fastest and the slowest run.** One core = `taskset -c 2` + `node --import ./bench-single-thread.mjs`
(snarkjs single-threaded); 12 threads = snarkjs's default.

Sources: before = `scratch/a1-migration/baseline/bench/` (code at `2c26b6a`, run 15:20–15:28 today); after =
`scratch/a1-migration/after/bench/` (16:09–16:17), `after/cfrg-large/` (16:18–16:21), `after/bench-verifier/`.

### 4.1 HALP login [M]

| | Before (Leg C) | **After (A1)** | A1 prototype (`leg-c-decision.md`) |
|---|---|---|---|
| Wallet, one core | 1,784 ms [1,750–1,840] | **544 ms** [525–595] | 540 ms |
| Wallet, 12 threads | 497 ms [486–525] | **215 ms** [211–242] | — |
| Website, one core (without parse) | 112 ms [106–146] | **80.6 ms** [78.2–104.5] | 81 ms |
| Website incl. parse, one core | not measured (the old e2e passed objects) | 92.6 ms [88.6–115.8] | — |
| Login, binary | 2,640 B | **1,136 B** | 1,136 B |
| Login, JSON as sent | 3,841 B | 2,653 B | — |
| Issuance (once per credential) | 122 ms | 122 ms | — |
| Proving key / witness wasm | 5,200,634 B / 2,240,230 B | 785,986 B / 2,165,108 B | — |
| Constraints | 7,288 | 1,125 | 1,125 |

Before: `bench-nym/bench-nym.json` (`halp.one-core`, `halp.all-cores`, brackets recomputed from its raw values
with the same nearest-rank rule). After: `bench-nym/halp-{one-core,all-cores}/bench-results.json`. The wallet
time is now the wall clock of one `proveAuth` call; before it was the sum of the four parts, timed separately.
The website time is the wall clock of `verifyLogin` now and the sum of Legs A + C and snarkjs verify before.

Parts, one core (medians, ms):

| Part | Before | After |
|---|---|---|
| Wallet: Leg A + Leg C / Leg A + D-link | 106.5 | 93.0 |
| Wallet: witness | 68.4 | 32.4 |
| Wallet: Groth16 prove | 1,595.6 | 398.6 |
| Wallet: self-check (G-15) | 10.8 | 20.6 [10.2–33.5] |
| Website: Leg A + Leg C / Leg A + D-link | 99.8 | 69.6 |
| Website: Groth16 verify | 11.1 | 10.5 |

The self-check median is higher after (20.6 against 10.8 ms) with a wide spread; at 12 threads it is 10.4 ms. I did
not look into it [N]. Groth16 prove is now 73% of the one-core wallet time (89% before).

A second 12-thread e2e run the same afternoon (`after/bench/e2e-12threads/`) gave wallet 229.6 ms [210.9–264.1],
website 82.6 ms [78.8–92.6]: the same picture, within the spread of the two runs. `bench-verifier.mjs`
(`after/bench-verifier/`, 15 runs): parse 11.7 ms, `verifyLogin` 80.6 ms (Leg A + D-link 69.6, committed Groth16
11.4).

### 4.2 Against CFRG per-verifier pseudonyms, one core [M]

CFRG at N ≤ 1,000: `bench-nym.mjs` as committed (`after/bench/bench-nym/RESULTS.md`). N = 3,000 and 5,000: the
MSM variant only, from the scratch copy with `MAX_MESSAGES = 8192` (`after/cfrg-large/cfrg.json`); the repo
variant was not run at those N (it is slower than MSM at every N).

| | HALP after (any N) | CFRG msm N = 1,000 | N = 3,000 | N = 5,000 |
|---|---|---|---|---|
| Prove | 544 ms [525–595] | 548 ms [540–632] | 1,392 ms [1,378–1,713] | 2,078 ms [2,030–2,588] |
| Verify | 80.6 ms | 294 ms [290–304] | 713 ms [709–733] | 1,054 ms [1,025–1,344] |
| Login size | 1,136 B binary / 2,653 B JSON | 32,616 B | 96,616 B | 160,616 B |
| Issuance (5 runs at N ≥ 3,000) | 122 ms | 1,064 ms | 2,754 ms | 4,036 ms |

Where HALP becomes cheaper (read between measured N ≤ 1,000, nothing extrapolated; `bench-nym.mjs`):

| Measure | vs CFRG repo, before → after | vs CFRG msm, before → after |
|---|---|---|
| Prove time | N ≳ 290 → **N ≳ 79** | never up to 1,000 → **N ≳ 991** |
| Verify time | N ≳ 22 → N ≳ 11 | N ≳ 188 → **N ≳ 90** |
| Login size, binary | N ≳ 63 → N ≳ 14 | N ≳ 63 → **N ≳ 14** |
| Login size, JSON | N ≳ 101 → N ≳ 63 | N ≳ 101 → N ≳ 63 |
| Issuance time | N ≳ 2 → N ≳ 2 | N ≳ 22 → N ≳ 24 |

The prove crossover against MSM (N ≈ 991) sits at the edge of the measured range, where the two medians are
4 ms apart (544 against 548 ms): read it as "about N = 1,000", not as a sharp point [A]. At N = 3,000 and 5,000
CFRG proves 2.6× and 3.8× slower than HALP. Times are library-bound (noble JavaScript and snarkjs WebAssembly
on both sides); sizes are not.

## 5. The `ms` search [M]

- `test/ms-leak.test.mjs` (20 checks): the search covers 20 text and 8 byte encodings of `ms` (decimal, hex,
  base64/base64url, raw bytes big- and little-endian at 32 B, 16 B and minimal length, −ms mod q) and the tags
  `ms·G1`, `ms·h1`, `ms·G_J`, `ms·IC_ms`. Haystacks: the HTTP request body (text and bytes), a binary encoding of
  the login, everything wallet and verifier print, the objects `proveAuth`, `verifyLogin` and
  `verifyLoginRequest` return, error messages and stacks, and 432 snarkjs logger lines (debug mode, passing and
  failing verify). Holders: two with random full-size `ms`, one with `ms ≥ 2^254`, one under the old 128-bit rule.
  **Result: no hit.** Positive controls: each of the 28 encodings, put in alone, is caught; a login with `v = 0`
  (`D = ms·IC_ms`) is caught by the tag pattern; `ms` printed or thrown inside the capture is caught; snarkjs's
  `publicSignals` inside the wallet does hold `ms` (index 5), and `proveAuth` drops it.
- Across one holder's logins at two domains only fixed or revealed fields repeat: `v` (the wire-format version
  field, `2`, not the blinding `v`), `purpose`, `revealedScalars`.
- Errors: a failed witness, a G-15 self-check refusal, an out-of-range `ms`, every verifier rejection and parse
  error carry no `ms`.
- `test/self-revoke.test.mjs`: one `/admin/self-revoke` over a real socket; request body, response and process
  output: no hit. e2e `msInMessageRefused`: a package that reveals `ms` as attribute 0 is refused at parse.

## 6. The stored-secret rule, old and new

| | Old (`2c26b6a`) | New | Tests |
|---|---|---|---|
| New secret | uniform on [0, 2^128), tagged `msBits = 128` [R: old `master-secret-manager.ts:300-307`] | `FieldOperations.randomMasterSecret()`: 48 random bytes mod q (bias < 2^-128), tagged `msBits = 255` [R: `crypto-utils.ts:66-69`, `master-secret-manager.ts:316-321`] | `master-secret.test.ts` "a new secret is tagged msBits=255 and loads"; e2e `storedSecrets.fullSizeFromManager` (≥ 2^128 drawn) |
| Load (`getMasterSecret`) | `msBits` must be 128, and `ms < 2^128` [R: old `:183-190`] | `checkStoredSecret`: `msBits = 255` → `0 ≤ ms < q`; `msBits = 128` → `0 ≤ ms < 2^128`; anything else refused. The stored value is checked as stored, not reduced mod q [R: `master-secret-manager.ts:105-118, 207`] | "full-size secret (msBits=255, ms ≥ 2^250) → accepted"; "old 128-bit secret (msBits=128) → accepted, exported and re-imported with its tag"; "ms ≥ q (q, q + 5, 2^256 − 1) with msBits=255 → refused"; "unknown msBits (250, 129, none, the string "255") → refused"; "msBits=128 with ms ≥ 2^128 → refused"; e2e `storedSecrets.stored128BitSecretLogsIn` (a hand-written v2 blob with `msBits = 128` logs in end to end) |
| Store | `ms < 2^128` [R: old `:138`] | `0 ≤ ms < q` and the rule of its tag [R: `:162-163`] | same file |
| Import | re-tagged `msBits = 128` [R: old `:271-275`] | keeps the tag of the export [R: `:287-293`] | "an import whose msBits is unknown → refused"; the export/re-import check above |
| At login | `proveAuth`: `ms < 2^128` | `proveAuth`: `0 ≤ ms < q` [R: `auth-orchestrator.ts:237`]; the circuit and `D` take any value mod q | `committed-groth16` "a holder with a full-size ms (≥ 2^254, < q)", "a holder … under the old 128-bit rule" |

A secret stored under the old rule keeps its smaller search space (about 2^64 Grover steps) until the holder is
issued a new credential with a new secret; there is no re-issuance flow yet [A, N].

## 7. Prompt and code disagree (the code was followed)

1. **Identity points.** `parseAuthPackage` accepts the identity point for `D`, `T_D`, `A` or `C'` (noble decodes
   it); such a login is then rejected by the D-link or Groth16, never accepted [R: `auth-orchestrator.ts`
   `parseAuthPackage`; M: e2e]. The special encoding `80` + zeros is refused. Not changed.
2. **Size.** `binarySize` counts five public values, `ch` included, although the website recomputes `ch`. The
   1,136 B therefore includes 32 B the website does not need [R: `auth-orchestrator.ts` `binarySize`].
3. **1,136 B** matches the prototype with the e2e credential (1 revealed attribute). The `wire-format` test
   credential gives 1,104 B [M].
4. **`c` uses SHA-512** (`mod q`), as before A1; `ch` uses SHA-256 [R: `auth-orchestrator.ts:214-216`].

## 8. Not checked [N]

- A written soundness proof of the D-link composition (`leg-c-checks.md` §5 is an argument [A], not a proof).
- The real ceremony: the dev key is single-party. A ceremony must output δ1 (plan updated, not run).
- Stage 6: the wallet-service does not call `proveAuth` yet; it must use `openCommittedProver`.
- The paper pipeline (`bench-pic.js`, `bench-emit-csv.mjs`, `gen-paper-tables.mjs`, `eval_figures/`) and the
  paper tables (step 10) were not touched.
- Phase 5 of the PQ plan (whether the raw-scalar extension is still needed with a full-size `ms`): noted, not checked.
- Mermaid diagrams in the overview: all 12 rendered without error in Mermaid 11.12.0 (a local copy, in a page under `scratch/a1-migration/mermaid/`) and looked at [M]; GitHub's and the PDF builder's renderers were not tried [N].
- Re-issuance of secrets stored under the old 128-bit rule.

## 9. How to rerun

```bash
bash scratch/a1-migration/run-suite.sh /home/zunaed/Desktop/research/Halp_system/scratch/a1-migration/after/suite
```

```bash
bash scratch/a1-migration/run-bench.sh /home/zunaed/Desktop/research/Halp_system/scratch/a1-migration/after/bench
```

```bash
bash scratch/a1-migration/run-cfrg-large.sh /home/zunaed/Desktop/research/Halp_system/scratch/a1-migration/after/cfrg-large
```

`run-suite.sh`: `npm run build`, the `tsc` test build, every `_tbuild/test/*.test.js` and `test/*.test.mjs`.
`run-bench.sh`: e2e at 12 threads (`RUNS=15`), then `bench-nym.mjs` (`CORE=2 REPS=15`: CFRG N ≤ 1,000 on core 2,
HALP on one core with `taskset -c 2` and `--import ./bench-single-thread.mjs`, HALP at 12 threads).
`run-cfrg-large.sh`: CFRG with MSM at N = 3,000 and 5,000 from the scratch copy
`scratch/a1-migration/cfrg-large/` (its `dist/bbs-cfrg.js` has `MAX_MESSAGES = 8192`; the repo keeps 1,024 at
`wallet-sdk/src/bbs-cfrg.ts:67`). Every script writes only under `scratch/`. Services typecheck:
`npx tsc --noEmit` in `verifier-service` and `wallet-service`.

## 10. Ready to commit

Nothing is committed, merged or pushed. On branch `a1-migration` (from `ban-model-a`, `2c26b6a`; `main` does not
have ban model A):

1. **Code, keys and tests** (one change; they only work together):
   - every modified and deleted file under `circuits/`, `wallet-sdk/`, `verifier-service/`, `wallet-service/`
     (`git status` lists them; §2);
   - the new files `wallet-sdk/src/groth16-committed.ts`, `wallet-sdk/test/{committed-groth16.test.mjs,
     ms-leak.test.mjs}`, `wallet-sdk/test/lib/`, and `verification_key_with_delta1.{json,sha256}` in
     `wallet-sdk/circuits/` and `verifier-service/circuits/`;
   - **`circuits/build/verification_key_with_delta1.{json,sha256}` need `git add -f`** (`circuits/build/` is
     ignored by `.gitignore:13`; the tests and benches read these two files).
2. **Docs:** `HALP_SYSTEM_OVERVIEW.md`, `TODO.md`, the modified `docs/*.md`, and the new `docs/a1-migration.md`.
   Untracked since before this work, your call: `docs/{a1-migration-prompt,leg-c-decision,leg-c-checks,
   usenix-abstract-and-contributions}.md` (the last two documents are cited by the others).
3. **Not for commit:** `scratch/a1-migration/` (baseline and after runs, the old build, the CFRG scratch copy,
   the Mermaid check page) and `scratch/leg-c-{decision,checks}/`, unless you want the raw results kept.

Not touched: `HALP_SYSTEM_OVERVIEW.pdf`, `docs/build_overview_pdf.py`, `paper/`, `eval_figures/`, the committed
bench results. Pre-existing and left alone: the tracked `circuits/build/halp-auth_1.zkey` (an intermediate key from
2026-12-07, before the BLS12-381 port) and the stale `wallet-sdk/dist/babyjub-noble.*` (`dist/` is ignored).
