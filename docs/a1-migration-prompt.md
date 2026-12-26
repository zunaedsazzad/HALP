# Task: replace Leg C with A1 (`ms` as a committed Groth16 input)

## Read first

- `docs/leg-c-decision.md`: §4.3 (A1 design and security), §7 (migration steps), §8 (what would change the
  decision).
- `docs/leg-c-checks.md`: the four checks. §2 covers `ms` leaks, §3 the δ1 pin, §4 the rejection cases and §5 the
  security argument.
- The prototypes. They are the reference for the protocol:
  - `scratch/leg-c-decision/lib/a1.mjs`, `scratch/leg-c-decision/tests-a1.mjs` (42 cases);
  - `scratch/leg-c-checks/lib/a1.mjs`, `scratch/leg-c-checks/check1-field.mjs` … `check4-rejects.mjs`,
    `scratch/leg-c-checks/bench.mjs`;
  - `scratch/leg-c-checks/circuits/halp-auth-a1.circom`.
- `HALP_SYSTEM_OVERVIEW.md`, `docs/pq-claim.md` and `docs/implementation-record.md`.

**The reports and prototypes are untracked.** They exist only in `/home/zunaed/Desktop/research/Halp_system`. Work
in that checkout, or copy them into your worktree before you start.

## My decisions

Fill these in before starting. Blank means the default.

| Decision | Choice | Default |
|---|---|---|
| Size of `ms` | **255 bits: uniform mod q. Decided 2026-12-26**; it replaces D1 (128 bits, 2026-12-09). See "Changing the size of `ms`" below | — |
| Circuit compiler flag | `--O1` / `--O2` | `--O1` (repo flags). `--O2` only after an R1CS-level check that it keeps every constraint |
| `jubjub-noble.ts` | delete / keep for R-2 | delete; R-2 is not built |
| Per-session pseudonym `P` | keep / remove | keep. It is not part of this task |

## Done when

- Every login path uses A1: SDK orchestrator, `e2e-halp.mjs` and the verifier service.
- New master secrets are uniform mod q. Secrets stored under the 128-bit rule still work.
- Leg C, `C_bj`, `blindingFactor` and the `Num2Bits(129)` range check are gone.
- All tests pass.
- The report below is written.

## Rules

- **Branch.** Create a new branch `a1-migration` from `ban-model-a` (2c26b6a). `main` (3f5a8db) does not have ban
  model A. Do not merge anything into it.
- **Git.** Do not commit, merge or push without asking me.
- **Tests.** Never weaken or delete an existing check or test to make the migration pass.
  - Tests that only exercise Leg C may be retired: `legc-rational-witness`, the `crossgroup-*` tests and
    `jubjub-noble`.
  - Retire them only through a table in the report: retired test → the attack it covered → the new test that covers
    the same attack, or why that attack no longer exists.
- **Keys and secrets.** Use development keys only (`circuits/build/pot_bls12381_dev-only.ptau`, untracked). Never
  print, log or send `ms`, `v`, `r` or any nonce. That includes errors, debug output, snarkjs logs and test output.
- **Marks.** Mark every statement in the report: measured [M], read in the code with file and line [R], argued [A],
  or not checked [N].
- **Conflicts.** If this prompt and the code disagree, trust the code and tell me.
- **How to run.**
  - Run scripts from `wallet-sdk/`: only its `node_modules` resolves snarkjs, circomlibjs and the BBS libraries.
  - snarkjs leaves worker threads alive, so end scripts with `process.exit()`.
- **Files to leave alone.**
  - Set `BENCH_OUT_DIR` to a scratch directory, so `paper/`, `eval_figures/` and the committed bench results are
    never overwritten.
  - Do not touch `HALP_SYSTEM_OVERVIEW.pdf` or `docs/build_overview_pdf.py`.

## The protocol

The prototype code is the reference.

- **Circuit.**
  - Public inputs: `[pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret]`, so `IC_ms = IC[6]`.
  - No Jubjub commitment, no `blindingFactor`, no range check on `ms`.
  - Bans stay out of the circuit (ban model A).
- **Wallet.**
  - Draw `v` and `ρ_v` fresh and uniform mod q for every login. Never reuse them, including on a retry.
  - `D = ms·IC_ms + v·δ1` and `T_D = ρ_ms·IC_ms + ρ_v·δ1`, where `ρ_ms` is Leg A's nonce for `ms` (shared, G-10).
  - The transcript starts with `HALP_AUTH_V4` and the 32-byte `VK_SHA256_D1`. `D` and `T_D` enter it before `c`
    and `ch` are derived.
  - `c` = transcript hash mod q. `ch = SHA-256("HALP_SNARK_BIND_V2" ‖ transcript) mod q` is a circuit public input.
  - `z_v = ρ_v + c·v mod q`.
  - Send `C' = C − v·G1`, never `C`.
  - Drop `masterSecret` from the snarkjs `publicSignals` inside the prover function, before anything is returned.
- **Verifier.**
  - Rebuild the 5 public values from the package. Never take them from the client.
  - Recompute the transcript, `c` and `ch`. Take `ŝ_ms` from Leg A.
  - Check `ŝ_ms·IC_ms + z_v·δ1 = T_D + c·D`.
  - Check `e(A, B) = e(α, β) · e(IC_0 + Σ_{i<6} x_i·IC_i + D, γ2) · e(C', δ2)`.
- **Key checks.** Both the wallet and the website run these when they load a key, and fail closed:
  - `γ2` is the G2 generator.
  - `δ1` is a valid, non-zero point in the G1 subgroup, and `e(δ1, g2) = e(g1, δ2)`.
  - `IC_ms ≠ 0`.
  - `VK_SHA256_D1 = vkHash(vk + vk_delta_1)` matches the pin.
  - δ1 read by `vkpin.readZkeyDeltas` equals δ1 from `snarkjs zkey export json`.
  - Keep `openPinnedProver` and its per-proof self-check unchanged.
- **Verifier service** (`verifier-service/src/services/auth-checks.ts`).
  - Replace `snarkjs.groth16.verify` with the committed-input verify.
  - Keep the order: consume challenge → parse → nonce → verify → ban.
  - Refuse (400) any request that still carries `publicSignals`, and any public value ≥ q.

## Changing the size of `ms`

- **Generation.** `FieldOperations.randomMasterSecret()` (`wallet-sdk/src/crypto-utils.ts:77`) draws uniform mod q,
  as `randomScalar()` does: 48 random bytes mod q, bias below 2^-128.
- **Range check.** It becomes 0 ≤ `ms` < q. The 2^128 bound (`MS_BITS`, `MS_BOUND`) existed only for Leg C.
- **Stored secrets.** `master-secret-manager.ts:183` refuses any stored secret whose `msBits` differs from
  `MS_BITS`. Do not lock out existing secrets:
  - accept `msBits = 128` with `ms` < 2^128;
  - accept the new value with `ms` < q;
  - refuse anything else;
  - new secrets get the new value.

  Old secrets keep the weaker bound (about 2^64 per holder) until they are re-issued. Say so in the report.
- **This changes an existing check on purpose.** It is not a weakening. In the report, give the old and new rule
  side by side, with a test for each case:
  - an old 128-bit secret is accepted;
  - a full-size secret is accepted;
  - `ms` ≥ q is refused;
  - an unknown `msBits` is refused;
  - `msBits = 128` with `ms` ≥ 2^128 is refused.
- **Logs and comments.**
  - `master-secret-manager.ts:297–304` prints "128-bit" and the secret's bit length. Drop the bit-length line.
  - Fix the comments that explain the 128-bit bound: `crypto-utils.ts:50–55`, `index.ts:29` and the
    `msBits` doc comment at `master-secret-manager.ts:84`.
- **Tests.** Check 1's 255-bit login becomes a real test. `e2e-halp.mjs` runs with a new full-size secret, plus
  one case with a stored 128-bit secret.
- **Not in this task.** With a full-size `ms`, plan Phase 5 may not need its raw-scalar extension: `ms` could be
  an ordinary committed message whose scalar the wallet uses in `D` and the circuit. Note this in
  `docs/pq-migration-plan.md` Phase 5 as something to check. Do not build it.

## Steps

0. **Baseline.** Before changing anything, on `ban-model-a`:
   - run the full test suite (`HALP_SYSTEM_OVERVIEW.md` §9);
   - run `e2e-halp.mjs` and `bench-nym.mjs`, saving their output to scratch.

   These are the same-machine "before" numbers.
1. **Do steps 1–9 of `docs/leg-c-decision.md` §7**, with these changes:
   - **Keys.** `export-keys.js` also writes `verification_key_with_delta1.json` and its `.sha256` (`VK_SHA256_D1`).
     Update `setup-provenance.json` and the R-3 ceremony plan: the ceremony must output δ1.
   - **Tests.** Port the cases from `scratch/leg-c-decision/tests-a1.mjs` and `scratch/leg-c-checks/check2–4` into
     `wallet-sdk/test`. They include the δ1 cases, the δ1 forgery with its control, `C` sent instead of `C'`, the
     tampered key on an internal wire, the `ms` search with its positive controls, and the splices.
   - **e2e.** Keep the 18 rejection cases that still apply.
     - `circuitRejectsAliasedMs` changes: the circuit now accepts the aliased value and the D-link rejects it. Keep
       the case and change the expected reason.
     - Add `wrongDelta1Refused`, `msInMessageRefused`, `cInsteadOfCPrimeRejected` and `publicSignalsInRequestRefused`.
   - **R-2.** In `docs/r2-identity-bound-ms.md`, note that it needs a new issuance link. Do not build R-2.
2. **Do not do step 10** (paper tables). Put the new numbers in scratch and in the record. I will update the paper.

## Checks at the end

- **Full test suite** (`HALP_SYSTEM_OVERVIEW.md` §9): TypeScript tests, every `test/*.test.mjs`, and `e2e-halp.mjs`.
- **`ms` search on the real code path.** Port check 2. Search the request body, the binary package, logs, errors and
  return values for every encoding of `ms`, with the positive controls.
- **Verifier service.** Test `verifyLoginRequest` in-process, and over HTTP through `/admin/self-revoke`.
  `/proof/verify/hybrid` stays 501: Stage 6 is not part of this task.
- **Benchmarks.**
  - **Method.** One core (`taskset -c 2` plus `bench-single-thread.mjs`) and 12 threads. 15 runs after one warm-up;
    report medians and p05–p95. Use an idle machine and run one benchmark at a time: parallel runs once inflated
    times about 1.9×.
  - **Comparisons.**
    - The baseline from step 0.
    - The A1 prototype numbers (540 ms wallet, 81 ms website, 1,136 B binary, `docs/leg-c-decision.md` §3).
  - **CFRG.**
    - Rerun `bench-nym.mjs` (HALP against CFRG) in one harness, up to N = 1,000.
    - Add N = 3,000 and 5,000 in a scratch copy with `MAX_MESSAGES` raised. Do not change the cap in the repo.
- **If you choose `--O2`:** check at R1CS level that it keeps every constraint, before keying it.

## Docs to update

- **`HALP_SYSTEM_OVERVIEW.md`** (md only):
  - the leg description, §5.6–§5.10 and the figures;
  - keep the §0–§10 numbers;
  - check every formula against the SDK in both directions, and render every Mermaid diagram.
- **`docs/pq-claim.md`.**
  - The λs term goes, and condition 3 adds the δ1 pin.
  - §1 and condition 1 move to a full-size `ms`: about 2^127 Grover evaluations per holder, and about 2^112 for
    one of 2^30 holders (√(q / T)).
  - Add that secrets minted under the 128-bit rule keep about 2^64 until re-issued.
- **`docs/pq-migration-plan.md` §0.1.** Record that D1 changed on 2026-12-26: `ms` is uniform mod q.
- **`docs/implementation-record.md`.** Add a new §18: what changed, the tests, and every measured number with its
  source file.
- **Other docs:**
  - `docs/defect-remediation-plan.md`: G-7 is closed by removal.
  - `TODO.md`.
  - `docs/leg-b-curve-migration.md`: a note in §8.
  - `docs/pq-migration-plan.md`: in Phase 6, the D-link replaces Leg C; remove the mod-ℓ_J risk row.
  - `docs/usenix-abstract-and-contributions.md`: replace the † numbers with the measured ones.

## Report

Write `docs/a1-migration.md`. It should contain:

- the files changed, added and deleted;
- the tests: counts before and after, and the retired-tests table;
- the measurements, before and after, from the same day;
- the result of the `ms` search;
- what was not checked;
- how to rerun everything.

Then stop. Do not commit, merge or push. Tell me what is ready to commit.

## Stop and ask me if

- a test would have to be weakened or deleted, other than those in the retired list;
- the code needs something that the security argument in `docs/leg-c-checks.md` §5 does not cover;
- a decision above is still open and the next step depends on it.
