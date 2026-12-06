# Plan: Remove Stack L, keep Stack N

**Goal:** remove the legacy Stack L implementation without losing anything Stack N relies on.
- Stack L is the mattr BBS+ library plus the static Baby JubJub commitment `C`.
- Stack N is bbs-noble blind issuance, plus Leg A, Leg B and the bounded Leg C under one Fiat–Shamir challenge.

**Status:** this is a plan only. Nothing has been deleted yet.

**Based on:** the repository at commit `78c5cddf` (working tree clean), 2026-12-07. Every file below was checked against the real import graph. Background is in [HALP_SYSTEM_OVERVIEW.md](HALP_SYSTEM_OVERVIEW.md).

---

## 0. Ground rules

1. **Recoverability first.** Before anything else, tag the current state as `stack-l-final`. Do all the work on a branch, `remove-stack-l`. Any deleted file can then be recovered with `git show stack-l-final:<path>`.
2. **One phase = one commit.** Each phase must end "green" (the checks in §6) before the next one starts. If a phase breaks something, revert only that commit.
3. **Delete Stack L crypto, not infrastructure.**
   - Stack N has no HTTP layer yet.
   - Some service parts don't depend on which crypto stack is used: the indexed Merkle tree, challenge/nonce manager, revocation, intrusion detection (IDS), session tracker, JWT and DID.
   - They stay, so the later Stage 5/6 integration (connecting Stack N to the services) has something to plug into.
4. **The paper's numbers must not lose their source.** Some figures are still measured with mattr. Move them off mattr (Phase 1) *before* the mattr dependency is removed.

### File classification

| Tag | Meaning |
|---|---|
| **DELETE** | Stack L only. Nothing in Stack N imports it. |
| **KEEP** | Used by Stack N, or crypto-agnostic infrastructure. |
| **STRIP** | The file stays, but its Stack L code paths are cut out. |
| **REWRITE** | Must change because it still points at Stack L (benches, docs, index). |

---

## Phase 0: Safety net and baseline (≈15 min)

```bash
git tag stack-l-final            # frozen copy of Stack L + Stack N together
git switch -c remove-stack-l
```

Record the baseline that every later phase is compared against:

```bash
cd wallet-sdk
npx tsc -p . --noEmit                                   # must be clean (it is, as of 78c5cddf)
npx tsc -p tsconfig.test.json && for t in _tbuild/test/*.test.js; do node $t || echo "FAIL $t"; done; rm -rf _tbuild
npm run build && node e2e-halp.mjs                      # writes bench-results.json
cp bench-results.json /tmp/bench-results.baseline.json
node gen-paper-tables.mjs && cp ../paper/halp-eval-tables.tex /tmp/tables.baseline.tex
```

Expected test counts:

| Test | Count |
|---|---|
| bbs-noble | 15 |
| babyjub-noble | 8 |
| blind-issuance | 7 |
| crossgroup-bounded | 18 |
| crossgroup-eq-bits | 13 |
| auth-orchestrator | 12 |
| nym-key | 12 |

These are assertion counts from the source files. Record the actual "passed" output.

---

## Phase 1: Move the paper's BBS+ measurements off mattr (do this before deleting anything)

**Why first:** `wallet-sdk/bench-emit-csv.mjs` §2 still times `@mattrglobal/bbs-signatures` (`blsSign` + `blsCreateProof`). It produces:
- `eval_figures/data/bbs_latency.csv`
- `eval_figures/data/scale_attrs.csv`

`halp_eval_figures.py` plots them as *"BBS+ only (Leg A)"* and *"BBS+ disclosure vs disclosed attributes"*. But Stack N's Leg A is **bbs-noble's** `proveHidden`, not mattr. So today that figure measures a library the system doesn't use. If mattr is deleted first, the figure can no longer be regenerated at all.

`hybrid_latency.csv`, `pic_latency*.csv`, `snark_latency.csv` and `verifier_breakdown.csv` already use Stack N and are unaffected.

| File | Action |
|---|---|
| `wallet-sdk/bench-emit-csv.mjs` | **REWRITE §2** (lines ~153–185): replace `generateBls12381G2KeyPair/blsSign/blsCreateProof` with `bbs.keyGen()`, `bbs.sign(sk, scalars)` and `bbs.proveHidden(sig, scalars, revealedIdx, c)`. Keep `ms` at index 0 hidden, as the real flow does. Sweep: 32-attribute credential, revealed `n ∈ {1,2,4,8,12,16,24,32}` drawn from indices 1..32, so the credential is 33 scalars including ms. Add a warm-up discard, because noble builds its wNAF tables lazily (already done for Leg C in §3). Remove the mattr import. |
| `wallet-sdk/bench-prover.mjs` | **DELETE.** It is superseded by `bench-emit-csv.mjs` + `bench-verifier.mjs`. It still uses mattr, a hard-coded absolute `ROOT`, and the old SNARK input shape. Nothing reads its output. |
| `scripts/test-bbs-e2e.js` | **DELETE** (mattr-only smoke test). |
| `scripts/benchmark_verifier.mjs` | **DELETE.** Its own header marks it deprecated and replaced by `wallet-sdk/bench-verifier.mjs`. |

Then regenerate and check:

```bash
cd wallet-sdk && npm run build && N_PIC_BITS=0 node bench-emit-csv.mjs   # N_PIC_BITS=0 keeps the slow bits baseline CSV
cd ../eval_figures && python halp_eval_figures.py
```

> ⚠ **The numbers will change.** mattr is a Rust→WASM build; bbs-noble is pure JS, so expect bbs-noble to be slower. That is the correct number for Stack N. Update any paper text that quotes the old BBS+ latency or the attribute-sweep slope.

**Gate:** CSVs regenerate, figures render, `grep -rn mattr wallet-sdk/*.mjs scripts/` returns nothing.

---

## Phase 2: Clean the wallet SDK

### 2a. Files

| File | Tag | Reason |
|---|---|---|
| `src/bbs-noble.ts` | **KEEP** | Leg A, blind signing. |
| `src/babyjub-noble.ts` | **KEEP** | Baby JubJub for Leg C. G and H must match the circuit's `BASE_H`. |
| `src/crossgroup-bounded.ts` | **KEEP** | Leg C, shipped. |
| `src/crossgroup-eq-bits.ts` | **KEEP** | Leg C baseline. `auth-orchestrator` and the paper comparison use it. |
| `src/blind-issuance.ts` | **KEEP** | Stack N issuance. |
| `src/auth-orchestrator.ts` | **KEEP** | `proveAuth` / `verifyAuth` / `snarkLegBInputs`. |
| `src/bbs-proof-utils.ts` | **KEEP** (looks legacy, isn't) | `blind-issuance` uses `credentialToMessages`. `credentialToMessagesWithCommitment` is Stack L only; delete that one function in Phase 5. |
| `src/crypto-utils.ts` | **KEEP** (looks legacy, isn't) | Contains `FieldOperations.MS_BITS=128`, `maskNullifier` and `randomMasterSecret`. `nym-key.test.ts`, `poseidon-hash` and `master-secret-manager` depend on it. |
| `src/master-secret-manager.ts` | **KEEP** | The only `ms` storage (keytar). Known defect G-3, a constant encryption key, should be fixed separately. |
| `src/poseidon-hash.ts` | **KEEP** (becomes the canonical Poseidon) | Circuit-correct: `deriveNullifier` masks to 252 bits. The Stack N wallet and verifier will need it for domainHash, pseudonym and nullifier. |
| `src/nullifier-manager.ts` | **KEEP** | Static per-domain Nf, circuit-consistent. The Stack N wallet needs it. |
| `src/snarkjs.d.ts` | **KEEP** | Types for Groth16 (Leg B) in the coming wallet integration. |
| `src/hybrid-proof-generator.ts` | **DELETE** | Stack L prover (mattr + static C + `bbsFingerprint`, with demo/placeholder fallbacks L-4/L-5). |
| `src/auth-proof-generator.ts` | **DELETE** | Older SNARK-only prover on `babyjub-commitment`. |
| `src/auth-types.ts` | **DELETE** | Types only, used only by the two provers above. Stack N's types live in `auth-orchestrator.ts`. |
| `src/babyjub-commitment.ts` | **DELETE** | Static commitment `C` (circomlibjs), replaced by `babyjub-noble` + Leg C's fresh `C_bj`. |
| `src/commitment-protocol.ts` | **DELETE** | Stack L Schnorr PoK on static `C` for `/request-anonymous`. |
| `src/credential-manager.ts` | **DELETE** | Stub. |
| `src/credential-manager-v2.ts` | **DELETE** | Stub. |
| `src/credential-manager-enhanced.ts` | **DELETE** | Built on `commitment-protocol`. |
| `src/proof-generator.ts` | **DELETE** | Stub (`'proof-stub'`). |
| `src/pseudonym-deriver.ts` | **DELETE** | Stub. It is *not* the real pseudonym, which is `Poseidon(ms, nonce, domainHash)`. |
| `src/public-parameters.ts` | **DELETE** | Stack L Pedersen generators. Stack N fixes G/H in `babyjub-noble.ts`. |
| `src/types.ts` | **DELETE** | Unreferenced. |
| `setup-params.ts` / `.js` / `.d.ts` | **DELETE** | Only drive `public-parameters.ts`. |
| `../public-parameters.json`, `../issuer-service/public-parameters.json` | **DELETE** | Output of the above. Only `credential-manager-enhanced` read them. |
| `src/README.md`, `README.md` | **REWRITE** | Describe Stack N modules only. |

### 2b. `src/index.ts`: REWRITE

Drop every legacy export. Keep:
- the namespaced Stack N exports;
- `MasterSecretManager`, `PoseidonHash`, `NullifierManager`;
- `credentialToMessages`, the `FieldOperations`/`G1Operations` re-export, and so on.

Optionally promote the Stack N namespaces to the top level now that nothing collides.

> Decision for you: keep the `BbsNoble.*` / `AuthOrchestrator.*` namespaces as they are, or flatten them? **Recommend keeping the namespaces.** Flattening is cosmetic and would touch the benches' import lines for no gain.

### 2c. `package.json`

- Remove `@mattrglobal/bbs-signatures`.
- Keep `circomlibjs`. Poseidon must match the circuit, and the bits baseline, `e2e-halp`, the benches and `babyjub-noble.test` all use it.
- Keep `snarkjs`, `keytar`, `@noble/*`.
- Run `npm install` to refresh the lockfile.

**Gate:**
- `tsc --noEmit` is clean.
- All 7 test files pass with the same counts as Phase 0.
- `node e2e-halp.mjs` passes.
- `bench-results.json` is the same shape as the baseline. Timings may differ slightly; the fields and the `ok` checks must match.

> **Expected breakage at this point:**
> - `issuer-service` and `wallet-service` stop compiling, because they import `BabyJubCommitment`, `CommitmentProtocol` and `HybridProofGenerator` from `wallet-sdk`.
> - That is why Phase 2 and Phase 3 are **merged into one commit**, or done back-to-back before the gate is declared.

---

## Phase 3: Strip Stack L crypto from the services (keep the shells)

After this phase, the services boot, `/health` works, and the infrastructure endpoints work. The issuance and login endpoints return **`501 Not Implemented — pending Stack N integration`** until Stage 5/6. That is honest, and better than leaving a broken Stack L path in place.

### 3a. issuer-service (port 3001)

| File | Tag | Notes |
|---|---|---|
| `src/services/bbs-plus-signer.ts` | **DELETE** | mattr signer. Also generates its own BBS+ key (L-6 root cause). |
| `src/services/commitment-verifier.ts` | **DELETE** | Stack L PoK check plus `sha256(issuerPublicKey)` AES key (L-2). |
| `src/services/jwt-manager.ts` | **DELETE** | Never imported. |
| `src/routes/credential-issuance.ts` | **STRIP** | Remove `/issue` and `/request-anonymous`. Also remove the mattr signing inside `/approve` and `/request`. **Keep** the request-queue workflow: `/pending`, `/approve`, `/reject`, `/request-status/:id`, `/status/:id`. Stage 5 will place `issuerBlindSign` here: `/request` carries a `BlindCommitMsg`, and `/approve` returns a `PartialSigMsg`. Until then `/request` returns 501. |
| `src/routes/did-management.ts`, `services/did-manager.ts`, `services/key-manager.ts` | **KEEP** | DID infrastructure. |
| `src/app.ts` | **KEEP** | |
| `public/index.html` | **STRIP** or **DELETE** | The admin UI calls the Stack L endpoints. Keep the pending/approve view if you want an admin page later. |
| `package.json` | **STRIP** | Remove `@mattrglobal/bbs-signatures`. Keep `wallet-sdk` (needed for `BlindIssuance` in Stage 5). |

### 3b. verifier-service (port 3002)

| File | Tag | Notes |
|---|---|---|
| `src/services/hybrid-verifier.ts` | **DELETE** | mattr verify + `bbsFingerprint` + static-C comparison. Before deleting, copy out the **public-signal ordering and registry-root / nonce checks**; Stage 6's `verifyAuth` + `groth16.verify` route needs them. |
| `src/services/auth-verifier.ts` | **DELETE** | Backs the old `/auth/verify`, which trusts client publicSignals (L-7). |
| `src/routes/auth-challenge.ts` | **STRIP** | Remove `POST /auth/verify`. **Keep** `POST/GET /auth/challenge`; Stack N must bind this nonce (fixes G-5). |
| `src/routes/proof-verification.ts` | **STRIP** | Remove the `/proof/verify` W3C VC path (mattr `blsVerify`). Make `/proof/verify/hybrid` return 501 until Stage 6. Keep its IDS, session-tracker and JWT wiring as the skeleton. |
| `src/utils/poseidon-hash.ts` | **DELETE** | Duplicate Poseidon. When needed, import `PoseidonHash` from `wallet-sdk`. That gives one implementation, guaranteed to match the circuit. |
| `src/services/snark-verifier.ts` | **KEEP + STRIP** | Groth16 wrapper, reused for Leg B. Remove its "demo mode" fallback, so a missing vk can never mean "accept". |
| `challenge-manager.ts`, `intrusion-detection.ts`, `jwt-manager.ts`, `revocation-manager.ts`, `session-tracker.ts`, `routes/revocation.ts` | **KEEP** | Crypto-agnostic. G-2 (self-revoke without proof, default admin key) is a separate security fix, not part of this removal. |
| `circuits/verification_key.json` | **KEEP** | `bench-emit-csv.mjs` and `bench-verifier.mjs` load the vk from this exact path. |
| `package.json` | **STRIP** | Remove `@mattrglobal/bbs-signatures`. Add `"wallet-sdk": "file:../wallet-sdk"`. Bump `@noble/hashes` to ^2 to match the SDK. |

### 3c. registry-service (port 3003): no changes

It contains no Stack L crypto. `indexed-merkle-tree.ts` (circomlibjs Poseidon, height 20) is exactly what Stack N's non-membership proof needs. `e2e-halp.mjs` currently uses an *empty* tree; wiring it to this service is Stage 6. G-1 (unauthenticated `/nullifiers/register`) is a separate security fix.

### 3d. wallet-service (port 3004)

| File | Tag | Notes |
|---|---|---|
| `src/services/anonymous-credential-requester.ts` | **DELETE** | Broken Stack L requester (L-1, L-3). |
| `src/routes/wallet.ts` | **STRIP** | Remove `/request-credential`, `/request-credential-anonymous`, `/check-request/:id`, `/verify`, `/authenticate`, `/authenticate/status`. All of them run `HybridProofGenerator` or the anonymous requester. **Keep** credential storage: `/store`, `/credentials`, `/credentials/:id` (GET and DELETE). Keep the `MasterSecretManager` import. The removed routes come back in Stage 5/6 as `holderCommit`→`holderUnblind` and `proveAuth`+Groth16. |
| `IMPLEMENTATION_SUMMARY.md` | **DELETE** | Describes the Stack L requester. |
| `public/index.html` | **STRIP** or **DELETE** | Same as issuer. |

**Gate:**
- `npx tsc -p . --noEmit` is clean in all four services.
- Each service starts (`npm run dev`) and answers `/health`.
- The registry `/merkle/root` and verifier `/auth/challenge` still respond.
- `grep -rn "@mattrglobal\|HybridProofGenerator\|BabyJubCommitment\|CommitmentProtocol\|bbsFingerprint" --include=*.ts --include=*.json */src */package.json` returns nothing. `bbsFingerprint` may remain *only* as the circuit's public input, set to `0` in `snarkLegBInputs`.

---

## Phase 4: Demos, scripts, docs

| Path | Tag | Notes |
|---|---|---|
| `frontend-demo/` | **DELETE** | Next.js pages only call Stack L endpoints (`/credentials/issue`, the old auth). Rebuild against Stack N after Stage 6; the old one stays recoverable from the tag. |
| `visa-application/index.html` | **DELETE** (optional) | Posts to `/api/visa/apply`, which no service implements. |
| `scripts/*.ps1` (smoke-test, test-anonymous-issuance, test-e2e-flow, test-full-flow, test-hybrid-flow, start-demo) | **DELETE** | All exercise Stack L flows (one even calls a non-existent `/proofs/verify`). |
| `scripts/start-all-services.ps1`, `start-services.ps1` | **KEEP one** | The services still exist; keep a single launcher. |
| `scripts/generate-real-proof.js` | **DELETE** | Old static-C Groth16 example, superseded by `e2e-halp.mjs`. |
| `scripts/temp-verify.json`, `scripts/diagram.txt` | **DELETE** | Scratch files. |
| `SUBSTRING_ERROR_ANALYSIS.md` | **DELETE** | Analysis of the Stack L service code being removed. |
| `_option1_backups/` | **DELETE** | Pre-git manual backups; git now covers this. |
| `wallet-sdk/gen-paper-tables.mjs` (~line 350) | **REWRITE** | The generated paper text says *"The HTTP demonstration services … do not yet carry Leg C"*. Reword so it no longer implies a working legacy demo. For example: the prototype's HTTP services currently expose only registry, challenge and revocation infrastructure; issuance and authentication run in-process. Regenerate `paper/halp-eval-tables.tex`. |
| `README.md`, each service's `README.md`, `routes/README.md` | **REWRITE** | Stack N only; mark the 501 endpoints as pending. |
| `HALP_SYSTEM_OVERVIEW.md` | **REWRITE** | Drop the two-stack framing. §4.1/§5 (Stack L flows) go. §8 shrinks to "decisions made". Defects L-1…L-8 are resolved by deletion; G-1…G-7 stay open. |

**Not part of this removal (leave alone):** `_circom_build/` (765 MB, circom compiler source, tracked) and `circuits/_circom_build/` (339 MB). They are tooling, not Stack L. Moving them out of git would be a separate repo-size cleanup.

---

## Phase 5: Final sweep and verification

1. **Leftover-reference sweep.** Every hit must be explained or removed:
   ```bash
   git grep -nE "mattr|blsSign|blsCreateProof|blsVerify|HybridProof|hybrid-proof|BabyJubCommitment|babyjub-commitment|CommitmentProtocol|commitment-protocol|credentialToMessagesWithCommitment|request-anonymous|public-parameters|auth-proof-generator|AnonymousCredentialRequester"
   ```
   After the sweep, delete `credentialToMessagesWithCommitment` from `bbs-proof-utils.ts`.
2. **Dependency sweep.** `npm ls @mattrglobal/bbs-signatures` returns nothing in every package. Refresh all lockfiles.
3. **Full re-run of Phase 0's baseline:** tsc, 7 test files, `e2e-halp.mjs`, `bench-verifier.mjs`, `gen-paper-tables.mjs`.
   - Diff `bench-results.json` and `halp-eval-tables.tex` against `/tmp/*.baseline.*`.
   - Only timing noise and the deliberate Phase 1 and Phase 4 text changes are allowed.
4. **Services:** all four compile and boot.
5. **Merge** `remove-stack-l` → `main` (or open a PR), and keep the `stack-l-final` tag permanently.

---

## 6. Gate checklist (used at the end of every phase)

- [ ] `wallet-sdk`: `npx tsc -p . --noEmit` is clean
- [ ] `wallet-sdk`: the 7 test files pass, with the same counts as the baseline
- [ ] `wallet-sdk`: `node e2e-halp.mjs` passes (incl. mix-and-match rejections)
- [ ] services (Phase 3+): each `tsc --noEmit` is clean and each `/health` responds
- [ ] paper artifacts (Phase 1+): CSVs, figures and tables regenerate

---

## 7. Risks and how the plan handles them

| Risk | Mitigation |
|---|---|
| Deleting something Stack N secretly needs | Every DELETE above was checked against the import graph (SDK src, tests, `.mjs` benches, services). Phase gates run the full Stack N e2e. Tag `stack-l-final` allows a one-command restore. |
| Paper figure loses its data source | Phase 1 migrates the BBS+ benches to bbs-noble *before* mattr is removed. |
| BBS+ numbers in the paper change | Intended: they now measure the library Stack N actually uses. Update the prose that quotes them. |
| No runnable HTTP demo between this cleanup and Stage 5/6 | Endpoints return explicit 501s. The infrastructure services keep running. The in-process `e2e-halp.mjs` remains the end-to-end proof. |
| Circuit/vk drift | No circuit change in this plan. Leave all three vk copies. Consolidating the duplicated circuit artifacts (`circuits/build`, `wallet-sdk/circuits`, `verifier-service/circuits`) is a later, separate step, because the benches hard-code those paths. |
| Two Poseidon implementations drift | After Phase 3 only `wallet-sdk/src/poseidon-hash.ts` (and inline circomlibjs in the `.mjs` scripts) remain. The verifier imports from the SDK. |

---

## 8. After this plan (not included here)

This plan only removes code. The remaining work to make Stack N a running system is Stage 5/6 from the Option 1 notes:

1. **Issuer** `/request` + `/approve`: `holderCommit` → `issuerBlindSign` → wallet `holderUnblind`.
2. **Wallet** `/authenticate`: `proveAuth` + `snarkLegBInputs` + Groth16, using the verifier's `/auth/challenge` nonce **inside** the FS transcript (fixes G-5). Strip `blindingFactorHex` before sending (G-6).
3. **Verifier** `/proof/verify/hybrid`: `verifyAuth` + `groth16.verify` + registry root + nonce single-use + Cbj equality.
4. **Registry**: feed the real root into the circuit instead of the empty tree.
5. **Security fixes:** G-1, G-2, G-3, G-4, and the G-7 docstring (bounded Leg C alone is 2^-8; soundness comes from the circuit's `Num2Bits(129)`).

**Suggested order of execution:** Phase 0 → 1 → (2+3 together) → 4 → 5. Estimated effort is about one focused day, most of it in Phase 1 (re-measuring) and Phase 3 (stripping routes carefully).
