# HALP change plan: post-quantum-unlinkable pseudonyms on standard (CFRG) BBS credentials

Date: 2026-12-09. Source: [pq-feasibility-report.md](pq-feasibility-report.md) (the "report").
Status: **Phases 0, 1, 2 and 3 implemented (2026-12-09), not committed.** Phases 4–12 not started.
**2026-12-26:** D1 changed (full-size `ms`), and Leg C was replaced by the D-link of method A1 (`ms` as a
committed public input of Groth16; [a1-migration.md](a1-migration.md)). Read "Leg C" in Phases 5–9 below as "the
D-link" where the text says so.

## 0. Decisions

### 0.1 Confirmed by you on 2026-12-09

| # | Question | Decision | What it means for the plan |
|---|---|---|---|
| D1 | `ms` size | ~~Keep 128 bits~~ **Changed by you on 2026-12-26: 255 bits, uniform mod q** | It came with A1, which needed a new circuit and zkey anyway (1,125 constraints, dev key, `docs/a1-migration.md`). New secrets: about 2^127 Grover work per holder, 2^112 for one of 2^30 (report §9.3 caveat). Secrets stored under the old 128-bit rule are still accepted and keep about 2^64 until re-issued. Until 2026-12-26: 128 bits, no circuit change |
| D2 | Leg A after the move to CFRG | **Standard CFRG proof** | Leg A is a byte-standard CFRG Blind-BBS proof. HALP's own data (Leg C first round, P, Nf, context) goes into the CFRG presentation header `ph`. HALP's Fiat–Shamir challenge becomes the CFRG challenge. |
| D3 | Trusted setup (R-3) | **Multi-party Groth16 ceremony** | Keep Groth16. The ceremony runs **once**, on the final circuit. Since 2026-12-17 Leg B is on BLS12-381 (`docs/leg-b-curve-migration.md`), and since 2026-12-26 it is the A1 circuit, so the ceremony runs on that build and must also output δ1 (published in `verification_key_with_delta1.json`, pinned as `VK_SHA256_D1`). It can run at any point after Phase 1. |
| D4 | Leg C hiding level | **2^-105 per repetition, +16 B** | Drop the redundant "extraction" parameter check. `PARAMS_DEFAULT` becomes `{t:128, λc:16, λs:105, R:8}`. Soundness still rests on the circuit's `Num2Bits(129)`, as it does today. *Moot since 2026-12-26: Leg C and `Num2Bits(129)` are removed.* |

### 0.2 Defaults I chose (say so if you want them changed)

| # | Default | Why |
|---|---|---|
| A1 | Implement CFRG BBS **ourselves on `@noble/curves`**; no new library | D2 needs the internal per-message nonce of `ms`, which BBS libraries do not expose. noble already has `hash_to_curve` and `expand_message_xmd`. This also keeps the no-new-runtime-dependency rule. |
| A2 | Remove the BBS+ code (`bbs-noble.ts` signing and proofs) after the CFRG code passes. The curve helpers that Leg C imports stay, moved to a small `bls-curve.ts` | One BBS implementation, as with the Stack L removal. Old code stays reachable from git history. I will **ask you before any tag or commit**. |
| A3 | Remove the legacy G1 base pseudonym (`G1Operations.derivePseudonym`) | It is the only discrete-log-based value derived from `ms` (report §3). It is never sent, but the paper can then state "no DL-hidden value exists". |
| A4 | zk-promises enrollment (report §8) is **not** in this plan | It is optional. It is listed as a possible Phase 12 with no detail. |
| A5 | The CFRG pseudonym baseline is built **in this repo, on the same noble arithmetic** as HALP | This gives a fair crossover comparison (report §7 caveat). |

### 0.3 Ground rules (carried over from the remediation work)

- **Git:**
  - No commit or push unless you ask.
  - Do not touch the tag `stack-l-final`.
- **Circuit and keys:**
  - No circuit change at all (D1). *Lifted once on 2026-12-26 for A1, by your decision (`docs/a1-migration.md`).*
  - The zkey changes only in Phase 9, and only with your OK at that time.
- **Paper outputs:** no overwrite of `paper/halp-eval-tables.tex` or `eval_figures/` outputs. Benches go to
  `BENCH_OUT_DIR=scratch/...`. I report the numbers and ask before regenerating the paper files.
- **Dependencies and services:** no new runtime dependency or external service.
- **Downloads:** any file download (for example the CFRG test-vector fixture JSON from GitHub) needs your OK
  first. The default is to copy the vectors by hand from the draft text.
- **Failure handling:** fail closed everywhere. Dev fallbacks only with `NODE_ENV=development`, with a loud
  warning.
- **Tests:**
  - Every behaviour change gets a regression test that fails before the change and passes after it.
  - After each phase, the full suite must pass before the next phase starts:
    - the `tsc` test build;
    - `test/*.test.mjs`;
    - `node e2e-halp.mjs`;
    - `tsc` for the four services.

---

## 1. Target system (what "done" looks like)

| Part | Today | After this plan |
|---|---|---|
| Credential signature | BBS+ `(A, e, s)`, HALP-specific generators and hashing (`bbs-noble.ts`) | **CFRG BBS `(A, e)`**, ciphersuite BLS12-381-SHA-256 (BBS -15) |
| Issuance | HALP blind BBS+: `C = s'·h0 + ms·h1`, Schnorr PoK, `s = s' + s''` | **CFRG Blind BBS -05**: `C = Q_2·secret_prover_blind + J_1·ms`, CFRG commitment proof, `BlindSign`, `BlindVerify`. One documented extension: `ms` is a raw 128-bit committed **scalar**, not a hashed message (same pattern as the nym draft's `prover_nyms`) |
| Leg A | CDL16 proof, challenge = HALP SHA-256 mod ℓ_bj, 656 B | **CFRG `BlindProofGen` output**, `ph` = HALP transcript, challenge = CFRG `hash_to_scalar` mod r. About 590 B (estimate) |
| Leg C | λs = 88, 1,552 B; link ① uses `c mod ℓ` | **Removed 2026-12-26 (A1).** Replaced by the D-link: `D = ms·IC_ms + v·δ1`, `T_D`, `z_v` (128 B), answered with Leg A's own response for `ms` under the one challenge mod q (= r) |
| Leg B (circuit, zkey) | `HalpAuth(20,129)` on BLS12-381, 19,837 constraints, single-party **dev-only** zkey (BN254 with 19,879 constraints until 2026-12-17; `docs/leg-b-curve-migration.md`) | Since 2026-12-26 the A1 circuit `HalpAuth()`: 1,125 constraints, six public inputs, `masterSecret` committed (2026-12-23 → 26: `HalpAuth(129)`, 7,288 constraints; record §17, §18). zkey from a **multi-party ceremony** that also outputs δ1, new `VK_SHA256_D1` pin; prover also checks the zkey is well-formed |
| `ms` | 128 bits | 255 bits, uniform mod q (D1 as changed on 2026-12-26); old 128-bit secrets still accepted |
| Baseline | none | **CFRG per-verifier pseudonyms** (`bbs-pseudonym.ts`, nym -05) and a crossover benchmark for N = 1, 10, 100, 1000 |
| HTTP | issuance and login answer 501 | Stage 5 issuance and Stage 6 login run on the new formats; end-to-end latency measured |
| Paper claim | "PQ-unlinkable, revocable" | "**Post-quantum computational** cross-verifier unlinkability for unlimited verifiers (Poseidon, Grover ≈ 2^127 per user since 2026-12-26; ≈ 2^64 for secrets stored under the old 128-bit rule); classical soundness and revocation" |

Login cost after the plan is an estimate:

- The prover stays at ≈ 790 ms, dominated by Groth16. *2026-12-17:* on BLS12-381 it is 1,046.8 ms (Groth16
  prove 878.3 ms), measured against 779.9 ms for a BN254 rerun the same day
  (`scratch/bench-bls12381-2026-12-17/bench-results.json`, `scratch/bench-bn254-baseline-2026-12-17/bench-results.json`).
- The verifier stays at ≈ 110 ms.
- The envelope is ≈ 3,550 B: Leg A −64 B, Leg C +16 B.

Phase 11 measures the real numbers.

---

## 2. Phase overview and order

The order follows report §10: the fastest path to the key crossover figure first. Phases 1 and 7 can run in
parallel with Phases 2–4.

| Phase | What | Depends on | Effort | Changes circuit/zkey? |
|---|---|---|---|---|
| 0 | Claim text, draft pins, baseline freeze | — | 1–2 days | no |
| 1 | Privacy hardening on the current stack (Leg C λs = 105, CRS check, legacy pseudonym removal, label fixes, `verifyAuth` fail-closed) | 0 | 1–1.5 weeks | no |
| 2 | CFRG BBS core + Blind BBS core (`bbs-cfrg.ts`, `bbs-cfrg-blind.ts`) + test vectors | 0 | 2–2.5 weeks | no |
| 3 | CFRG per-verifier pseudonym baseline (`bbs-pseudonym.ts`) | 2 | 1 week | no |
| 4 | Crossover benchmark (`bench-nym.mjs`) — **key figure** | 3 | 2–3 days | no |
| 5 | HALP issuance on Blind BBS with raw committed `ms` | 2 | 1 week | no |
| 6 | Leg A = standard CFRG proof with `ph`; orchestrator v3; Leg C on the mod-r challenge | 1, 5 | 1.5–2 weeks | no |
| 7 | Hiding proof write-up + HVZK simulator tests | 1 (Leg C part), 6 (Leg A part) | 1–2 weeks (parallel) | no |
| 8 | Remove BBS+; move benches/tests; docs | 6 | 2–3 days | no |
| 9 | Multi-party ceremony + new pin (phase 1 included: HALP's own BLS12-381 Powers of Tau) | 1 (the prover-side CRS check) | 2–3 days of work + coordination | **new zkey (your OK)** |
| 10 | Stage 5 issuance + Stage 6 login over HTTP on the new formats | 6, 8 | 2–3 weeks | no |
| 11 | Final benchmarks, paper tables (with your OK), docs | 4, 9, 10 | 3–4 days | no |
| 12 | *(optional, not planned)* zk-promises enrollment | 10 | — | — |

The total is about **10–13 weeks** for one developer, or about 9 weeks if Phase 7 runs alongside.

---

## 3. Phases in detail

### Phase 0 — claim and baseline freeze (1–2 days)

**Done 2026-12-09:** `docs/pq-claim.md`; baseline in `scratch/bench-baseline-2026-12-09/`.

**Goal:** fix what the paper may claim before any code moves, and keep a baseline to compare against.

1. Write the claim paragraph in `docs/pq-claim.md` (new). It contains:
   - computational post-quantum unlinkability through Poseidon, per user (2^64 Grover), with the multi-target
     bound √(2^128/T);
   - soundness, issuer unforgeability and revocation are classical only;
   - the comparison to CFRG's information-theoretic bound of at most N−1 contexts;
   - revealed attributes and network metadata are out of scope.
2. Pin the draft versions: BBS -15, Blind BBS -05, per-verifier linkability -05. Record the known draft
   inconsistencies (report §9.11).
3. Keep the baseline numbers from `scratch/bench/` (2026-12-09 run: 791 / 110.7 ms, 3,595 B) as the
   "before" column.

**Done when:** you have reviewed `pq-claim.md`. No code changes.

### Phase 1 — privacy hardening on the current stack (1–1.5 weeks)

**Done 2026-12-09 (1a–1e).** Benchmarks rerun into `scratch/bench-phase1-2026-12-09/`: no measurable time cost, +16 B (`implementation-record.md` §5.5). `paper/halp-eval-tables.tex` is not regenerated.

These changes do not depend on CFRG and make the current system match the claim.

#### 1a. Leg C hiding 2^-88 → 2^-105 (D4)

Changes in `wallet-sdk/src/crossgroup-bounded.ts`:

- Remove the extraction check `t + 2λc + λs + 1 ≤ 249` (`:200-205`) and the `EXTRACT_BITS` constant (`:175`).
- Keep the no-wrap check `t + λc + λs + 1 ≤ 250` (`:197`) and `R·λc ≥ 128` (`:209`).
- Add one new check: the circuit bound `B = 129` satisfies `2^zBits + 2^(B+λc) < ℓ_bj`. Name the 129 as a
  constant that must equal the circuit's `msBitWidth`.
- `maxLambdaS(t, λc) = 249 − t − λc` (`:186`).
- New parameter sets:

  | Set | Before | After | Size |
  |---|---|---|---|
  | `PARAMS_DEFAULT` | `{t:128, λc:16, λs:88, R:8}` | `{t:128, λc:16, λs:105, R:8}` | 1,552 → 1,568 B (`z_ms` 30 → 32 bytes per repetition) |
  | `PARAMS_BALANCED` | `{…, λs:104, R:16}` | `{t:128, λc:8, λs:113, R:16}` | — |
  | `PARAMS_CONSERVATIVE` | `{…, λs:118, R:128}` | `{t:128, λc:1, λs:120, R:128}` | — |

- Rewrite the docstring (`:47-101`). It should state:
  - the soundness theorem that is actually used: given the circuit's knowledge-sound `ms_bj < 2^129`, one
    accepting repetition with `2^zBits + 2^(B+λc) < ℓ_bj` forces integer equality;
  - that Leg C alone remains 2^-8 sound (the rational-witness attack).
- `verifyAuth` (`auth-orchestrator.ts:545`): make `snarkCommitment` **required**. Without it Leg C is used
  standalone, and the forgery becomes a full break (report §9.6). Benches that time Legs A + C alone pass the
  commitment explicitly.

Tests:

- `test/crossgroup-bounded.test.ts:51-75`:
  - remove the "extraction" assertion and the `/extraction condition fails/` case;
  - add a case: parameters that violate the circuit-bound condition are rejected;
  - keep the λs-at-ceiling assertion with the new formula.
- **New `test/legc-rational-witness.test.mjs`** (regression). It rebuilds the audit's attack (commit to `a/b`,
  grind until `b | c_i`) at the old and the new parameters:
  - `verifyCrossGroup` alone accepts. This documents the standalone weakness, so the test asserts it.
  - The forged `C_bj` has no opening below 2^129, so a circuit witness built from the attacker's opening
    fails `Num2Bits(129)`.
  - No valid SNARK exists for the forged `C_bj`, so `verifyLogin` rejects the package (`Cbj-snark`).
- `test/nonce-reuse-extraction.test.ts`, `auth-orchestrator.test.ts`, `single-use-state.test.ts`: update the
  expected z bounds and sizes where asserted.
- e2e: the Leg C size becomes 1,568 B. Add an e2e check that `z_ms < 2^250` and no abort occurs in 1,000 honest
  runs (statistical, fast).

#### 1b. Prover-side CRS well-formedness check (report §9.7)

- `wallet-sdk/src/vk-pin.ts`: add `assertZkeyWellFormed(zkey)`. It reads the zkey header and checks that
  `δ1 ∈ G1` and `δ2 ∈ G2` are not the identity and are on the curve and in the subgroup. The cost is
  milliseconds.
- `circuits/scripts/export-keys.js`: also run the full `snarkjs zKey.verifyFromR1cs(r1cs, ptau, zkey)` and
  refuse to export on failure.
- e2e and the future Stage 6 prover call `assertZkeyWellFormed` next to `assertZkeyPinned`.
- New test (in `test/vk-pin.test.mjs`): a zkey with δ set to the identity is refused, and the real one passes.

#### 1c. Remove the legacy G1 base pseudonym (A3)

- `crypto-utils.ts:231-254`: remove `deriveNymKey` and `derivePseudonym`.
- `master-secret-manager.ts`:
  - remove the `pseudonym` metadata field when writing (`:302-319`), and ignore it when reading old blobs;
  - remove `deriveContextPseudonym` (`:348`) and `getBasePseudonym` (`:399`).
- `test/nym-key.test.ts`: delete. Add a check to `test/master-secret.test.ts`: an old blob with a
  `pseudonym` field still loads, and new blobs contain no G1 point.

#### 1d. Labels that must not reach the paper

- `bench-pic.js:114`: print `challenge space 2^{R·λc}` and "standalone soundness 2^-8, system soundness via
  circuit range check" instead of `soundness 2^-128`.
- The same wording in `gen-paper-tables.mjs` wherever it says "soundness".

#### 1e. Documentation

Update the Leg C rows, the z bound (`:190`) and the nonce-sharing paragraph in `HALP_SYSTEM_OVERVIEW.md`.

**Done when:** the full suite and the e2e pass; Leg C is 1,568 B at 2^-105 per repetition; the new tests fail on
the old code; no `derivePseudonym` remains.

### Phase 2 — CFRG BBS core and Blind BBS core (2–2.5 weeks)

**New file `wallet-sdk/src/bbs-cfrg.ts`.** It implements BBS -15 for BLS12-381-SHA-256 only, on noble:

| Function | Draft section | Notes |
|---|---|---|
| `hashToScalar(msg, dst)` | -15 §4.2.2 | `expand_message_xmd(msg, dst, 48, sha256)`, OS2IP mod r (noble `hash-to-curve.expand_message_xmd`) |
| `createGenerators(count, apiId)` | §4.1.1 | seeded `expand_message` chain → `hash_to_curve_g1` |
| `messagesToScalars(msgs, apiId)` | §4.1.2 | DST `api_id ‖ "MAP_MSG_TO_SCALAR_AS_HASH_"` |
| `calculateDomain(pk, Q1, gens, header, apiId)` | §4.2.3 | — |
| `keyGen`, `skToPk` | KeyGen section | `KEYGEN_DST` (§8.3.1 vectors) |
| `coreSign` / `coreVerify` | §3.6 | `e = hash_to_scalar(SK ‖ msgs ‖ domain)` — deterministic |
| `proofInit` / `proofChallengeCalculate` / `proofFinalize` / `coreProofVerify` | §3.7 | **exposes the random scalar `m~_j` per undisclosed index** (needed by D2) |
| octet encodings | §4.2.5 | signature 80 B; proof `272 + 32·U` B |

Design notes:

- The random scalars come from `randomBytes(48)` mod r. Tests use the draft's "mocked random scalars" (its
  DST) so the output matches the vectors byte for byte.
- `proofInit` returns its state as a single-use object, like the G-10 fix (a second finalize throws).

**New file `wallet-sdk/src/bbs-cfrg-blind.ts`.** It implements Blind BBS -05 on the core above:

- `commit` / `coreCommitVerify` (§4.1, §4.3.1), with the challenge-form proof
  `(C, s^, m^_1..m^_M, challenge)`, size `112 + 32·M`;
- `blindSign` (§4.2.1, `B_calculate` §5.2);
- `blindVerify` (§4.2.2);
- `blindProofGen` / `blindProofVerify` (§4.2.3–4.2.4), built from `proofInit` / `proofFinalize`.

Both Phase 3 (the pseudonym baseline) and Phase 5 (HALP issuance) use it.

Tests:

- **New `test/bbs-cfrg.test.ts`.** It runs the -15 test vectors for BLS12-381-SHA-256:
  - generators;
  - `hash_to_scalar`;
  - `map_to_scalar`;
  - key generation;
  - a single-message signature;
  - a multi-message signature;
  - proofs with mocked scalars (valid and invalid cases).
- **New `test/bbs-cfrg-blind.test.ts`:** the Blind -05 §10.1 vectors (commitment, blind signature, proof).

  The vectors are copied from the draft text into `test/vectors/bbs-15-sha256.json`. Using the GitHub fixture
  files instead is a **download, so I will ask first**.
- Property tests: tampering with any proof byte fails; a second `proofFinalize` throws.

**Done when:** every applicable -15 and Blind -05 vector passes. This phase changes nothing else.

**Done (2026-12-09).** Nothing outside the four new files and the vector files in `test/vectors/` changed;
`index.ts` does not export them yet.

- `test/bbs-cfrg.test.ts`: 31 checks. Every BLS12-381-SHA-256 vector of -15 passes byte for byte, including
  the proofs through the split `proofInit` / `proofChallengeCalculate` / `proofFinalize` API.
- `test/bbs-cfrg-blind.test.ts`: 43 checks.
  - Generators, commitments and blind signatures pass byte for byte.
  - The -05 proof vectors print wrong challenges (`pq-claim.md` §5.1). Against them the test checks every
    other byte, given the printed challenge. For N = 0 it also shows that the printed challenge is the §5.4
    challenge without N.
  - The code follows §5.4. Upstream's corrected fixtures (commit `56e54dd`, fetched with your OK and kept
    verbatim in `test/vectors/cfrg-blind-fixtures-56e54dd/`) pass byte for byte: all eleven proofs with every
    traced value, N > 0 included. The test checks each fixture file's git blob hash first.
  - Feeding the build the -05 bug (no N when N = 0) fails all eight N = 0 fixtures; swapping C and C~ in the
    challenge fails the three N > 0 ones.
- Property tests:
  - one-byte changes to a -15 proof (473 variants) and to a Blind proof with N = 4 (1,005 variants) are
    rejected;
  - a second finalize throws (G-10), and a test shows the leak it prevents;
  - `m~_j` is exposed for every hidden index, the prover blind and committed messages included.
- The -15 and -05 vectors were copied by hand from the draft text into `test/vectors/`.

### Phase 3 — CFRG per-verifier pseudonym baseline (1 week)

**New file `wallet-sdk/src/bbs-pseudonym.ts`.** It implements per-verifier linkability -05 on `bbs-cfrg.ts`
and `bbs-cfrg-blind.ts` (Phase 2).

| Function | Section |
|---|---|
| `commitWithNym(blindMsgs, N)` | §7.1.1 — appends N raw `prover_nyms` |
| `blindSignWithNym(sk, pk, commit, msgs, header, N)` | §7.1.2 — `header ‖ I2OSP(N,8)`, `B += J_last·signer_nym_entropy` |
| `verifyFinalizeWithNym(...)` | §7.1.3 — `nym_secrets[-1] = prover_nyms[-1] + signer_nym_entropy` |
| `proofGenWithNym(..., contextId)` / `proofVerifyWithNym(...)` | §7.2–7.3, §8 — `OP = hash_to_curve_g1(ctx, api_id)`, `z = hash_to_scalar(ctx, api_id ‖ "VECT_NYM_SECRETS")`, `pseudonym = OP·Σ nym_i z^i`; `COM_DIS_` generators |

Follow §8 (not §5) where they disagree on `api_id`, and check it against the §13 vectors.

Tests:

- **New `test/bbs-pseudonym.test.ts`:**
  - the -05 §13.1 vectors (N = 1 and N = 10);
  - the same context gives the same pseudonym;
  - different contexts give different pseudonyms;
  - N is bound by the header, so a proof with a different N fails.

**Done when:** the vectors pass. HALP is not touched.

**Done (2026-12-09).** Three new files and nothing else:

- `src/bbs-pseudonym.ts` (627 lines);
- `test/bbs-pseudonym.test.ts`;
- `test/vectors/bbs-nym-05-sha256.json`, copied by hand from the draft text and hash-checked while copying.

No HALP file changed, and `index.ts` does not export the module. A test checks that no other `src` module
refers to it.

- **API.** It follows the draft's parameter lists, not the sketch in the table above:
  - `commitWithNym(blindMessages, proverNyms)`;
  - `blindSignWithNym(SK, PK, commitmentWithProof, lengthNymVector, signerNymEntropy, header, messages)`;
  - `verifyFinalizeWithNym(...)`, which returns `nym_secrets`;
  - `proofGenWithNym(PK, signature, header, ph, nymSecrets, contextId, ...)`, which returns the proof, the
    48 B pseudonym and `add_zkp_info`;
  - `proofVerifyWithNym(PK, proof, header, ph, pseudonym, contextId, lengthNymVector, ...)`;
  - `calculatePseudonym`.

  Proof generation is split into init → challenge → finalize, as in Phase 2, and the state is single use (G-10).
- **`test/bbs-pseudonym.test.ts`: 45 checks.**
  - Every §13.1 vector passes byte for byte, N = 1 and N = 10:
    - generators;
    - 4 commitments;
    - 7 signatures (domain, B, signature, `nym_secrets`);
    - 16 proofs (T1, T2, Ut, domain, pseudonym, challenge, proof, `add_zkp_info`).
  - The same context gives the same pseudonym. Another context or credential gives another one. A proof
    verifies only with its own context and pseudonym.
  - **N is bound by the header.** From a 10-nym signature, proofs that claim N = 1, 5 or 9 fail, and so does
    the honest proof read as N = 9 or 11. The same scalars signed with N = 1 in the header give a valid 1-nym
    proof.
  - Tampering: every one-byte change to a 1,304 B proof (1,325 variants) and to the pseudonym is rejected.
  - Against a quantum computer, N pseudonyms of one Prover are unlinkable and N + 1 are linked (N = 1, 3, 10).
- **Two draft issues needed a decision** (`pq-claim.md` §5.2):
  - §7.1.2 creates one blind generator too many; the vectors use the Blind count.
  - §5 omits the DSTs that §8.3 and the vectors use.
- **`pq-claim.md` §3 corrected.** The CFRG baseline covers N contexts, not N − 1: §10.1 is off by one against
  itself. The proof size now includes the 8-byte prefix.
- **Full suite after Phase 3:** 29 test files with 329 checks, `e2e-halp.mjs` with all 17 rejection cases, and
  `tsc` in the four services. All pass.
- **For Phase 4:** at most 1,024 signed scalars, so N = 1000 leaves room for 23 messages.

### Phase 4 — crossover benchmark: the key figure (2–3 days)

**New `wallet-sdk/bench-nym.mjs`:**

- For N ∈ {1, 10, 100, 1000}, measure CFRG pseudonym issuance, proof generation, verification and size.
- HALP is measured in the same run: e2e numbers for its login, issuance and verification.
- Both sides use the same noble arithmetic (A5). Write the median, p95 and raw arrays to
  `BENCH_OUT_DIR/bench-nym.json` and CSV.
- Add a second table that holds HALP's Groth16 fixed and states which part of each side is library-bound
  (snarkjs wasm vs noble JS). That way a reviewer can see what an optimised BBS library would change.

**Done when:** you have the table and a plot draft in `scratch/`. Paper files are not touched until you approve.

Expected shape (from the report's proxy): CFRG wins below N ≈ 100; size breaks even at N ≈ 100; HALP is
constant.

### Phase 5 — HALP issuance on Blind BBS with raw committed `ms` (1 week)

> **To check first (2026-12-26, not built).** With a full-size `ms` (D1 as changed), this phase may not need its
> raw-scalar extension at all: `ms` could be an ordinary committed message, and the wallet would use its scalar
> (the output of `messages_to_scalars`) in `D` and in the circuit. Check that the scalar is uniform mod q and that
> nothing else needs the raw value, before building step 1. Steps 2's "`ms < 2^128`" checks become "`ms < q`".

1. **The `ms` extension, isolated and named** (in `bbs-cfrg-blind.ts`).
   - Add `commitScalars(scalars)`: the same as `commit`, but committed values are passed as **raw scalars**,
     not mapped by `messages_to_scalars`. The precedent is nym -05 §7.1.1.
   - `ms` is committed scalar 0, on generator `J_1`, at proof index `L + 1`.
   - No signer entropy is added to `ms`.
   - Document this in `docs/pq-claim.md` as the one deviation from plain Blind BBS.
2. **Rewrite `wallet-sdk/src/blind-issuance.ts`.**
   - The API stays: `issuerKeyGen`, `holderCommit`, `issuerBlindSign`, `holderUnblind`,
     `verifyCredentialSig`, `credentialAttributesToScalars`.
   - New wire types: `BlindCommitMsg = {commitmentWithProof}`; `PartialSigMsg = {signature (A,e)}`. There is no
     `s''` any more.
   - The holder keeps `secret_prover_blind` (replacing `s'`) and stores `(A, e, secret_prover_blind)`.
   - Signer messages = VC attributes through CFRG `messages_to_scalars`.
   - The header holds the credential type and the issuer DID, for domain separation.
   - The holder checks `ms < 2^128` before committing. *Since 2026-12-26: `ms < q`.*
   - The issuer **cannot** check the range of `ms`; that stays enforced at login by the circuit (unchanged).
     *Since 2026-12-26 (A1) no range is needed: `ms` is one value mod q everywhere.*
3. **`bbs-proof-utils.ts`:** `credentialToMessages` keeps its canonical bytes. Only the scalar mapping changes
   (CFRG `map_to_scalar` instead of the 32-byte SHA-256 reduction).

Tests:

- `test/blind-issuance.test.ts` is rewritten:
  - round trip;
  - the issuer refuses a commitment with a bad proof;
  - a wrong `ms` fails verification;
  - the committed `ms` is never hashed;
  - `ms ≥ 2^128` is refused at the holder.
- New: issuance where the committed scalar is a hashed message must **not** verify as a HALP credential (it
  guards the extension).

**Done when:** the vectors and the round trip pass. Login still runs on BBS+ until Phase 6, so the e2e keeps
passing on the old path.

### Phase 6 — Leg A as a standard CFRG proof; orchestrator v3 (1.5–2 weeks)

> **Since 2026-12-26 the D-link replaces Leg C** (method A1). Steps 1.2, 1.6, 2 and 3 below are written for it.
> Leg C's `c mod ℓ_J` challenge, its per-repetition `c_i` and `C_bj` are gone, so the CFRG challenge (mod r = q)
> is used directly.

1. **Prover flow in `auth-orchestrator.ts` `proveAuth`:**
   1. `bbs-cfrg-blind` `proofInit` over `(A, e)`, with:
      - undisclosed = hidden attributes, `secret_prover_blind` and `ms`;
      - output: `(Abar, Bbar, D, T1, T2)` and the nonce `m~_ms`.
   2. D-link commit with `ρ_ms = m~_ms`: `v, ρ_v ←$ Z_q`, `D = ms·IC_ms + v·δ1`, `T_D = m~_ms·IC_ms + ρ_v·δ1`.
   3. `ph` = the HALP transcript (`HALP_AUTH_V4` today, then V5):
      `VK_SHA256_D1 ‖ purpose ‖ challengeId ‖ verifier challenge ‖ domainHash ‖ D ‖ T_D ‖ P ‖ Nf ‖ nonce`.
      The issuer pk, the disclosed messages and Leg A's points are already inside the CFRG challenge.
   4. `c = proofChallengeCalculate(..., ph)`. This is the CFRG challenge, mod r.
   5. `proofFinalize(c)` gives the standard Leg A proof. `sMs = m^_ms`.
   6. D-link response `z_v = ρ_v + c·v`.
   7. SNARK binding challenge = `SHA256("HALP_SNARK_BIND_V3" ‖ ph ‖ Abar ‖ Bbar ‖ D_cfrg ‖ c) mod q` (q is the
      BLS12-381 scalar field; it was `mod p_BN254` until the 2026-12-17 port; `D_cfrg` is the CFRG proof's own
      point D, not the D-link's). `challenge` is public input 3 of 6. Then the Groth16 proof with `ms`
      committed, and `C' = C − v·G1`.
2. ~~`crossgroup-bounded.ts`~~ (removed 2026-12-26). The D-link needs no change of challenge: it is already
   mod q, which is the CFRG r.
3. **Verifier (`verifyAuth`, `verifyLogin`):**
   - rebuild `ph` from the verifier's own challenge record and the package;
   - run the standard `blindProofVerify(pk, proof, header, ph, disclosed)`;
   - read `m^_ms` from the proof at the `ms` index;
   - the D-link equation `m^_ms·IC_ms + z_v·δ1 = T_D + c·D`;
   - every existing check (domain, values < q, the committed Groth16 check with the verifier's own five public
     values and `D`, the pinned `VK_SHA256_D1`) stays.
4. **Wire format** (`toWire`, `parseAuthPackage`): replace `legA` with the CFRG proof octets plus a `header`
   field; the strict parser rejects the old shape.
5. **`verifier-service/src/services/auth-checks.ts`:** no logic change. The pinned issuer keys
   (`ISSUER_PUBLIC_KEYS`) stay G2 points, now CFRG public keys.
6. **e2e (`e2e-halp.mjs`):** CFRG issuance → login. All rejection cases must still be rejected (22 since
   2026-12-26). Two new cases:
   - **`phTamperRejected`**: any change to `ph` breaks the CFRG proof.
   - **`legAStandardVerifies`**: Leg A passes a plain `blindProofVerify` called with no HALP code around it,
     which shows D2.

Tests rewritten for the new Leg A:

- `test/auth-orchestrator.test.ts` (21 checks);
- `wire-format.test.ts`;
- `login-context.test.ts`;
- `domain-binding.test.ts`;
- `single-use-state.test.ts`;
- `nonce-reuse-extraction.test.ts`;
- `challenge-binding.test.mjs`;
- `domainhash-forgery.test.mjs`;
- `domain-origin.test.mjs`;
- `self-revoke.test.mjs`;
- `investigation/phase1-defects.mjs`.

Each keeps its intent. Only the way credentials and packages are built changes.

**Done when:** the full suite and the e2e pass on CFRG credentials; Leg A is accepted by the stand-alone CFRG
verifier; the mix-and-match splices (Leg A from user X, D-link and Groth16 from user Y) are still rejected.

### Phase 7 — hiding proof and simulator tests (1–2 weeks, parallel)

1. **`docs/pq-hiding-proof.md`** (paper appendix draft). It is a hybrid argument against an **unbounded**
   adversary, one hybrid per component:
   - Leg A: perfect CFRG proof ZK, as in -15 §6.10;
   - Leg C perfect parts, plus the statistical `z_ms` term: 8·2^-105 per login;
   - Groth16: perfect ZK for a well-formed CRS (Phase 1b check);
   - wide-reduction randomness, ≈ 2^-128.

   Conclusion: Q logins are within ≈ Q·2^-102 of a view in which `ms` enters only through
   `{Poseidon(ms, d), Poseidon(ms, n, d)}`. The PRF assumption on Poseidon is stated as an assumption.
2. **New `test/hvzk-simulator.test.ts`:**
   - Build Leg C transcripts **without `ms`** (responses first, then solve for `T`) and show the verifier
     accepts them.
   - Then do the same for the CFRG Leg A, after Phase 6.
   - A chi-square / distribution check on 10,000 simulated vs real `z_ms` values at a reduced parameter set,
     where the 2^-λs difference is visible, to show the test can detect a leak.

**Done when:** the document is written and the simulator test passes.

### Phase 8 — remove BBS+ and tidy up (2–3 days)

1. Move the curve helpers that Leg C uses (`curve` export: `bls`, `Fr`, `mulG1`, `fAdd`, `fMul`, `fc`) from
   `bbs-noble.ts` to a new `bls-curve.ts`. Update imports in `crossgroup-bounded.ts`, `crossgroup-eq-bits.ts`
   and the benches.
2. Delete the BBS+ code from `bbs-noble.ts`, and the file if empty. Delete `test/bbs-noble.test.ts` (replaced by
   `bbs-cfrg.test.ts`). Update `index.ts` exports (`BbsNoble` → `BbsCfrg`). **Before deleting, I ask you
   whether to tag the last BBS+ state.**
3. Update the benches to the new formats: `bench-verifier.mjs`, `bench-emit-csv.mjs`, `gen-paper-tables.mjs`
   (it reads sizes) and `bench-pic.js`.
4. Docs:
   - overview §0, §2, §4, §5 and §7;
   - mark `docs/option1_hidden_ms_link_proof.md` as historical where it describes BBS+;
   - `verifier-service/README.md` (issuer key format);
   - `docs/build_overview_pdf.py` text rows.

**Done when:** `grep -r "bbs-noble\|BbsNoble"` finds only history and docs; the full suite and the e2e pass.

### Phase 9 — multi-party Groth16 ceremony (D3)

It runs once, on the A1 circuit of 2026-12-26 (the circuit changed with A1; D1 as changed). It needs Phase 1b,
so that provers can check well-formedness of the result. **It must output δ1**: δ1 is in the final zkey only;
`export-keys.js` reads it twice, checks it, and publishes `verification_key_with_delta1.json` and `VK_SHA256_D1`.

Since the BLS12-381 port (2026-12-17, `docs/leg-b-curve-migration.md` §6) the ceremony has two phases.
The Hermez Powers of Tau is BN254-only, so phase 1 is HALP's own BLS12-381 Powers of Tau
(`snarkjs powersoftau new bls12381 15`, the same contributors, then a beacon); phase 2 is the
circuit-specific step below. `circuits/scripts/trusted-setup.js` runs both phases with one party and labels
everything DEV-ONLY (`circuits/build/setup-provenance.json`); that dev key is what the tests and benches use
until this phase replaces it.

1. **Tooling (2 days):** `circuits/scripts/ceremony/`. The `snarkjs` commands are the ones already in
   `docs/defect-remediation-plan.md:152-171`.
   - `00-freeze.sh`: hashes of the circuit, r1cs, ptau and circom version → `transcript.json`.
   - `10-init.sh`: `groth16 setup` → `halp_0000.zkey`.
   - `20-contribute.md`: instructions for one contributor (download the latest zkey, `zkey contribute` with OS
     entropy, publish the printed hash, wipe).
   - `30-beacon.sh`: a public randomness value fixed in advance.
   - `40-verify-export.sh`: `zkey verify`, export, `export-keys.js` (writes the new `VK_SHA256` and `VK_SHA256_D1`,
     and `verification_key_with_delta1.json`).
2. **Dry run (1 day):** three local contributors. It must produce a verifying zkey, a new pin, and pass the full
   suite and the e2e with the new pin.
3. **Real ceremony (your part):** at least 3 independent contributors, at least one outside the project. I
   prepare the instructions. You pick the people and the beacon source.
4. **After it:** publish the transcript and δ1; update `VK_SHA256_D1` (and `VK_SHA256`) in the overview §3, the
   README and the paper. The new zkey replaces the dev one **only with your OK**.

**Done when:** the published transcript verifies, the new pin is set everywhere, and the full suite and the e2e
pass.

### Phase 10 — Stage 5 issuance and Stage 6 login over HTTP (2–3 weeks)

This is overview §10 items 1–4, on the new formats.

1. **Issuer** (`issuer-service/src/routes/credential-issuance.ts`):
   - `/credentials/request` accepts `BlindCommitMsg` (CFRG commitment with proof);
   - `/approve` runs `issuerBlindSign` and returns `PartialSigMsg`;
   - calls `issuancePolicy().recordIssued` (R-2);
   - persists the request queue (`openLog`);
   - the issuer BBS key comes from configuration, required outside development.
2. **Wallet** (`wallet-service/src/routes/wallet.ts`):
   - `/request-credential` runs `holderCommit`, keeps `secret_prover_blind`, then `holderUnblind` and
     `verifyCredentialSig`, and stores the result;
   - `/authenticate` takes the **verifier URL**, runs `loginDomain`, fetches the challenge, then
     `proveAuth` + Groth16 and posts the result. It makes no registry request. Groth16 runs only through `openPinnedProver`
     (`vk-pin.ts`: pin, δ check and a self-check of every proof; since G-15, 2026-12-23, the two key checks
     alone are not enough).
3. **Verifier** (`/proof/verify/hybrid`):
   - `verifyLoginRequest(body, {purpose: 'login', …})`;
   - IDS feeding on failure, as self-revoke does;
   - `sessionTracker.recordSession` + `jwtManager.sign`.
4. **Bans:** nothing to do in the wallet; `verifyLoginRequest` already asks the registry (record §17).
5. **UIs:** the wallet and verifier pages, the self-revoke form and the registry form.

Tests:

- the route tests' 501 assertions flip;
- a new `test/http-login.test.mjs` starts all four services in-process (temp `HALP_DATA_DIR`) and runs issue →
  login → ban → login refused;
- latency: `bench-http.mjs` on loopback, plus a WAN profile (added delay).

**Done when:** a live issue → login → ban → refused flow passes, and the latency numbers are in `scratch/`.

### Phase 11 — final numbers and docs (3–4 days)

1. Rerun into `scratch/bench-final/`:
   - `e2e-halp.mjs`, `bench-pic.js` (`BITS_LIST=`), `bench-verifier.mjs`, `bench-nym.mjs` and `bench-http.mjs`;
   - on an idle machine, sequentially (lesson from the audit).
2. Report before/after against Phase 0's baseline.
3. **With your OK**, regenerate `paper/halp-eval-tables.tex` and the figures.
4. Final docs: overview, `pq-feasibility-report.md` (status note), `pq-claim.md`, `pq-hiding-proof.md`.

---

## 4. Where your input is needed later (not now)

| When | What I will ask |
|---|---|
| Phase 2 | OK to download the CFRG test-vector fixture files from GitHub, or keep copying them by hand from the draft text (default). **Answered 2026-12-09:** OK for the corrected Blind BBS fixtures (SHA-256 suite, commit `56e54dd`) |
| Phase 4, 11 | OK to regenerate the paper tables and figures from the new numbers |
| Phase 8 | Whether to tag the last BBS+ state before deleting it |
| Phase 9 | Contributor names and the beacon source; OK to replace the dev zkey and pin |
| Any phase | Commits, only when you ask |

## 5. Risks to watch while building

| Risk | Where it bites | Mitigation |
|---|---|---|
| CFRG drafts change (BBS -15, Blind -05, nym -05) | Phases 2, 3, 5 | Pin versions (Phase 0); keep the vectors in the repo; one `api_id` constant per draft |
| Draft inconsistencies (nym §5 vs §8.3 `api_id`; Blind `signer_blind` unused) | Phase 3, 5 | Follow the sections the vectors match; note it in `pq-claim.md` |
| Exposing `m~_ms` from `proofInit` breaks single use | Phase 2, 6 | Single-use state object (as G-10), test for a second finalize |
| Dropping the extraction check weakens something unexpected | Phase 1a | Written theorem + the rational-witness regression test against the circuit; `verifyAuth` fail-closed without the SNARK commitment |
| "Standard BBS" disputed because of the raw-scalar `ms` | Paper | One named extension, the same pattern as nym -05; Leg A verifies with a plain CFRG verifier (Phase 6 test) |
| Benchmark unfairness (snarkjs wasm vs noble JS) | Phase 4, 11 | Same arithmetic for the BBS parts; a separate column that names library-bound costs |
| The ceremony depends on outside people, and since the BLS12-381 port it includes a phase 1 of our own | Phase 9 | The dry run first (both phases); ceremony scheduling can start any time after Phase 1 |
| Stage 5/6 needs keytar and all services | Phase 10 | In-process test harness with temp `HALP_DATA_DIR`; dev mode only in tests |
