# HALP: what is implemented and tested (record for the paper)

Date: 2026-12-09. Repository: commit `f869553` plus uncommitted work (§1).

This file lists the work done so far: what each piece does, where it is, how it is tested, and the measured
numbers. It is written so that the paper can be drafted from it. Each number names its source file.
"**Paper note**" lines suggest wording, or flag something that must not be claimed.

Companion documents:

- `HALP_SYSTEM_OVERVIEW.md`: the system design and the defect table.
- `docs/defect-remediation-plan.md`: the security fixes, with an implementation log (§7).
- `docs/pq-feasibility-report.md`: the post-quantum analysis.
- `docs/pq-migration-plan.md`: the phased plan and the decisions.
- `docs/pq-claim.md`: the claim wording the paper may use, and the pinned CFRG draft versions.

Contents:

1. Status at a glance
2. The system as measured
3. Security hardening of the existing system
4. Post-quantum direction: decisions and claim (plan Phase 0)
5. Phase 1: privacy hardening
6. Phase 2: CFRG BBS (-15) and Blind BBS (-05) on noble
7. Phase 3: CFRG per-verifier pseudonyms (-05), the baseline
8. Test inventory
9. Numbers for the paper
10. What the paper can say now, and what it cannot
11. Open items
12. Where things are

---

## 1. Status at a glance

| Work | Status | Where |
|---|---|---|
| Stack L removed; Leg A measured with the in-repo BBS+ (`bbs-noble.ts`) instead of the mattr library | committed (`fd6ee0a`…`6460a91`, `3d03d39`). Tag `stack-l-final` (`9e097fb`, on an earlier copy of the history) has the same tree as `a7fecba` on `main`: the last state with Stack L | — |
| Nonce-reuse extraction regression test | committed (`1eabff6`) | `wallet-sdk/test/nonce-reuse-extraction.test.ts` |
| G-11 and G-12: login domain binding (**circuit change**, new dev zkey) | committed (`1d08511`, 2026-12-07) | §3 |
| G-1 … G-10, G-13, admin key, R-1 pin, R-2 option 1 | committed (`f869553`, 2026-12-07) | §3 |
| R-3: verification-key pinning (`VK_SHA256`); R-2 option 2 design spec | **uncommitted** (staged), 2026-12-08 | §3 |
| Post-quantum feasibility report, change plan, claim document (Phase 0) | **uncommitted**, 2026-12-09 | §4 |
| PQ Phase 1: privacy hardening, plus a benchmark rerun | **uncommitted**, 2026-12-09 | §5 |
| PQ Phase 2: CFRG BBS -15 and Blind BBS -05 cores, with test vectors | **uncommitted**, 2026-12-09 | §6 |
| PQ Phase 3: CFRG per-verifier pseudonyms -05 (the baseline), with test vectors | **uncommitted**, 2026-12-09 | §7 |
| PQ Phases 4–11 (crossover benchmark, CFRG issuance and Leg A, hiding proof, BBS+ removal, ceremony, HTTP, final numbers) | not started | `pq-migration-plan.md` §2 |

The full suite passes on the current tree (2026-12-09, after Phase 3): 29 test files with 329 checks, `e2e-halp.mjs` with
17 rejection cases, and `tsc` for the four services (§8). The circuit and the zkey are unchanged since `1d08511`.

---

## 2. The system as measured

HALP lets a holder of one issuer credential log in to any number of verifiers. Each verifier sees a stable
per-verifier nullifier that it can ban, and verifiers cannot link a holder across domains.

**Credential.**

- BBS+ signature `(A, e, s)` on BLS12-381, implemented in-repo on `@noble/curves` (`wallet-sdk/src/bbs-noble.ts`).
- The messages are `[ms, attributes…]`. `ms` is a 128-bit master secret, uniform, chosen by the holder
  (`crypto-utils.ts`, `MS_BITS = 128`), and stored encrypted (G-3).
- Blind issuance (`blind-issuance.ts`): the holder sends `C = s'·h0 + ms·h1` with a Schnorr proof of knowledge,
  the issuer signs without seeing `ms`, and `s = s' + s''`.

**Login.** Three proofs are bound by one Fiat–Shamir transcript, `HALP_AUTH_V2` (`auth-orchestrator.ts`, G-5).
The transcript contains:

- purpose, challengeId, the verifier's challenge, registryRoot, the pinned issuer public key, domainHash;
- the revealed attributes;
- the first rounds of Legs A and C;
- `P`, `Nf` and the session nonce.

The Fiat–Shamir challenge is `SHA-256(transcript) mod ℓ_bj`. The SNARK's public `challenge` is
`SHA-256("HALP_SNARK_BIND_V1" ‖ transcript) mod p_BN254`.

| Leg | What it proves | Size (bench configuration) |
|---|---|---|
| **A** (BBS+ proof, CDL16 style) | Possession of an issuer signature with `ms` hidden; its response `sMs` for `ms` is shared with Leg C (link ①) | 656 B |
| **B** (Groth16 on BN254, circuit `HalpAuth(20, 129)`) | `C_bj` opens to `ms` with `Num2Bits(129)`; `Nf = low252(Poseidon(ms, domainHash))`; `P = Poseidon(ms, nonce, domainHash)`; `Nf` is not in the domain's 20-level indexed Merkle tree of bans | ≈ 1,385 B as snarkjs JSON with the 8 public signals |
| **C** (bounded-response cross-group equality, `crossgroup-bounded.ts`) | `P_bls = ms·G + τ·H` on BLS12-381 G1 and `C_bj = ms·G + ρ·H` on Baby JubJub commit to the **same integer** `ms`; R = 8 repetitions | 1,568 B (1,552 B before Phase 1) |

Circuit facts:

- 19,879 constraints: 13,159 non-linear and 6,720 linear (`pq-feasibility-report.md` §5).
- Hermez powers of tau, 2^16.
- Public signals, in order: `[pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge,
  domainHash, sessionNonce]`.

**Verifier** (`verifier-service/src/services/auth-checks.ts`, `verifyLoginRequest`), in this order:

1. consume the single-use challenge record;
2. check the record's domain, the challengeId and the purpose; record the session nonce (replay guard);
3. `verifyLogin`: Legs A and C, and that P, Nf, nonce, `C_bj`, domainHash and the SNARK challenge match the
   package and the verifier's own context;
4. Groth16 against the pinned verification key;
5. one atomic registry check that the root is current and `Nf` is not banned (503 if the registry is down,
   401 for a stale root, 403 for a banned `Nf`).

**Registry.** One indexed Merkle tree of banned nullifiers per domainHash. Writes are signed with Ed25519 by
the domain's verifier key, and every write goes into a hash-chained audit log (G-1b).

**Prototype limits:**

- The HTTP issuance (Stage 5) and login (Stage 6) endpoints answer 501. Logins are measured in-process by
  `wallet-sdk/e2e-halp.mjs`.
- Legs A and C run on one thread in JavaScript (noble). snarkjs proves with its default worker pool, one
  worker per logical CPU (12 here). The bench files label the runtime "single-threaded JavaScript"; that
  holds for Legs A and C only.

---

## 3. Security hardening of the existing system

The defect table of `HALP_SYSTEM_OVERVIEW.md` lists all of these. G-11 and G-12 were fixed first (commit
`1d08511`). Each of G-1 … G-10 and R-1 … R-3 was then reproduced against the code before it was fixed
(`wallet-sdk/test/investigation/phase1-defects.mjs`). G-13 turned up while fixing G-2. Every fix has a
regression test that fails on the old code. Details are in `docs/defect-remediation-plan.md` §7.

| ID | Problem found | Fix | Regression test |
|---|---|---|---|
| G-11 | `domainHash` was a **private** circuit input. A banned holder picked a fake domain, got a nullifier that was not in the tree, and logged in: a PoC with the real tree and vk accepted 3/3 forged logins | `domainHash` became public input 6. `verifyLogin` rejects a transcript or public `domainHash` other than the verifier's own. **Circuit change, new dev zkey** | `domainhash-forgery.test.mjs`, `domain-binding.test.ts`, 4 e2e cases |
| G-12 | The login domain was a free string chosen by the client. A PoC showed: `evil.example` naming `bank.example` harvested the user's bank nullifier (cross-site linking); a banned user got fresh nullifiers at the same bank with `BANK.example`, `bank.example.` or `bank.example:443` | One `canonicalizeDomain` (lowercase, IDNA→punycode, one trailing dot and the port dropped). The wallet takes the domain from the verifier's https origin and refuses a mismatching challenge. The verifier requires `VERIFIER_DOMAIN` | `domain-origin.test.mjs`, `domain.test.ts` |
| G-5 | No proof depended on the verifier's challenge: a captured login was accepted under a new challenge, on another instance or after a restart | The verifier context goes into the transcript (`HALP_AUTH_V2`), and the SNARK challenge is derived from the transcript. The challenge is rejection-sampled below `p_BN254` and consumed before any expensive check. The verifier recomputes everything from its own record | `login-context.test.ts`, `challenge-binding.test.mjs`, 4 e2e cases |
| G-6 | The package's JSON included `C_bj`'s blinding factor `r`. Then `C_bj − r·H = ms·G` is a **static cross-domain tag** | `r` leaves the package (it is kept in a module-private `WeakMap`). Explicit `toWire()`; strict `parseAuthPackage()` | `wire-format.test.ts` |
| G-10 | Answering two challenges from one prover state leaks `ms`: `(s1−s2)/(c1−c2)` for Leg A, and the same over ℤ for Leg C | The prover state is single-use: finish zeroes the nonces, and a second finish throws | `single-use-state.test.ts`; `nonce-reuse-extraction.test.ts` (a permanent PoC that must fail to recover `ms`) |
| G-7 | Leg C's docstring claimed 2^-120 soundness. A rational-witness forgery (audit of 2026-11-24) is accepted with probability 2^-8 | Documented. System soundness rests on the circuit's `Num2Bits(129)`. Extended in Phase 1a (§5.1) | `circuit-bounds.test.mjs` (`ms = 2^129` and `ℓ_bj + 5` rejected, `2^129 − 1` accepted) |
| R-1 | Nullifier aliasing `low252(H + p)` | Already prevented by `Num2Bits_strict` in the circuit; pinned by a test | `circuit-bounds.test.mjs` group 2 |
| G-1 | Registry writes had no authentication. Nullifiers were keyed by string, so other spellings of a banned value read as unbanned. One global tree | (a) canonical 64-hex value in (0, 2^252); (b) per-domain trees, Ed25519-signed writes (±60 s window, nonce replay refused), hash-chained audit log | `registry-domains.test.mjs` |
| G-2 | Self-revoke accepted any nullifier with no proof; the admin key had a hard-coded default; a failed registry write was reported as success | Self-revoke needs a fresh login proof with purpose `self-revoke`, and the verified `Nf` is revoked. The admin key is required (≥ 32 B) and compared in constant time. A failed write answers 502 | `self-revoke.test.mjs`, `verifier-secrets.test.mjs` |
| G-13 | Found while fixing G-2: the verifier never loaded its vk (wrong path), so it would have rejected every proof | Path fixed | `self-revoke.test.mjs` (a real proof verifies through the route) |
| G-3 | The key encrypting `ms` at rest was SHA-256 of a constant | Random 32-byte KEK in the OS keychain; AES-256-GCM with DID-bound AAD; passphrase export with scrypt (N = 2^17, r = 8, p = 1); fail closed without a keychain | `master-secret.test.ts` |
| G-4 | All state was in memory: a registry restart lifted every ban | Append-only fsync'd JSONL logs (hash-chained for the registry), replayed at boot. Services refuse to start without `HALP_DATA_DIR` outside development | `restart-persistence.test.mjs`, `registry-domains.test.mjs` |
| G-8 | Without a registry, the verifier handed out challenges over a placeholder root | Fail closed: 503 + Retry-After | `registry-root-failclosed.test.mjs` |
| G-9 | JWT secret `dev-secret`; no `iss`, `aud` or `jti`; no algorithm pin | HS256 pinned; secret required (≥ 32 B); `iss`/`aud`; random `jti`; 15-minute `exp` | `verifier-secrets.test.mjs` |
| R-2 | A banned holder who gets a new credential has a fresh `ms`, so fresh nullifiers everywhere | Option 1 built: at most one live credential per vetted identity (stored only as an HMAC), and a cool-down after revocation (default 30 days). Option 2 (threshold-OPRF-derived `ms`) is a **design spec only** (`docs/r2-identity-bound-ms.md`) | `issuance-policy.test.mjs` |
| R-3 | Single-party Groth16 setup; the verification key was not pinned | `VK_SHA256` = SHA-256 of the canonical vk JSON (`8ae640da…`, `vk-pin.ts`). The verifier refuses to start without a matching key; the e2e prover checks the zkey against the pin (`assertZkeyPinned`). The multi-party ceremony is **not run** yet (plan Phase 9) | `vk-pin.test.mjs`, e2e `unpinnedKeysRefused` |

**Paper note.** Some fixes change the protocol, and the paper's protocol description must include them:

- verifier context and SNARK challenge derived from the transcript (G-5);
- `domainHash` as a public input checked against the verifier's own domain, with the domain taken from the
  verifier's origin (G-11, G-12);
- single-use prover state (G-10);
- `r` never on the wire (G-6);
- Leg C's soundness through the circuit's range check (G-7);
- the pinned verification key (R-3).

The rest is deployment hygiene: G-1, G-2, G-3, G-4, G-8 and G-9.

**Still a limit:** R-2 option 1 rate-limits re-issuance; it does not make bans permanent.

---

## 4. Post-quantum direction: decisions and claim (plan Phase 0)

### 4.1 Decisions (made 2026-12-09)

| # | Decision | Consequence |
|---|---|---|
| D1 | Keep `ms` at **128 bits** | No circuit change, no new zkey. The claim is NIST category 1 per holder, with the multi-target caveat |
| D2 | Leg A becomes a **standard CFRG Blind-BBS proof**; HALP's data goes in the presentation header `ph` | Needs a CFRG BBS implementation that exposes the per-message nonce of `ms` (Phase 2 provides it) |
| D3 | **Multi-party Groth16 ceremony** | Runs once, since the circuit does not change (Phase 9) |
| D4 | Leg C hiding **2^-105 per repetition** (+16 B) | Done in Phase 1a |

Defaults (`pq-migration-plan.md` §0.2):

- A1: implement CFRG BBS ourselves on `@noble/curves`, with no new dependency.
- A2: remove BBS+ after the switch.
- A3: remove the legacy G1 pseudonym (done, Phase 1c).
- A4: zk-promises enrollment is out of scope.
- A5: build the CFRG pseudonym baseline on the same arithmetic, so the comparison is fair.

### 4.2 The claim (`docs/pq-claim.md` §1, verbatim)

> HALP gives post-quantum *computational* cross-verifier unlinkability for an unlimited number of verifiers.
> Every value a holder sends at login hides the master secret `ms` either perfectly or statistically, against
> an adversary with unlimited computing power. The only values that depend on `ms` are Poseidon outputs: the
> per-verifier nullifier `Nf = low252(Poseidon(ms, domainHash))` and the per-session pseudonym
> `P = Poseidon(ms, nonce, domainHash)`. Linking one holder's sessions across verifiers therefore needs a
> Poseidon preimage (or a distinguisher for Poseidon as a PRF keyed by `ms`). With a 128-bit `ms`, Grover's
> search costs about 2^64 Poseidon evaluations per targeted holder (NIST category 1, like AES-128 key search).

The claim holds under four conditions:

1. **Per target.** Finding *any one* of T holders in a domain costs ≈ √(2^128/T); for T = 2^30 that is ≈ 2^49.
2. **Statistical terms.** Leg C leaks at most 8·2^-105 = 2^-102 per login, so Q·2^-102 over Q logins
   (it was Q·2^-85 at λs = 88). Random scalars are 48 bytes reduced mod q, so "perfect" means ≈ 2^-128.
3. **Well-formed proving key.** Groth16 hides the witness for any CRS with δ ≠ 0, whoever ran the setup. The
   e2e prover checks this (Phase 1b), and the Stage 6 SDK prover must do the same. The ceremony is about
   soundness, not privacy.
4. **Poseidon.** There is no published quantum analysis of circomlib BN254 Poseidon as a PRF; Grover is
   assumed to be the best attack.

**Not claimed:**

- everlasting unlinkability (one `Nf` determines `ms` information-theoretically);
- post-quantum soundness or revocation (a quantum computer forges credentials and non-membership proofs);
- unlinkability of revealed attributes;
- network or timing unlinkability;
- same-verifier unlinkability (`Nf` is stable by design).

**Versus CFRG BBS per-verifier pseudonyms (`draft-irtf-cfrg-bbs-per-verifier-linkability-05`, 16 Nov 2026):**

| | HALP | CFRG per-verifier pseudonyms |
|---|---|---|
| Hiding against a quantum computer | computational (Poseidon) | information-theoretic, "limited everlasting" |
| Contexts covered | unlimited | N contexts: N pseudonyms of one holder are unlinkable, N + 1 are linked; with N = 1, two contexts link (§7.5; -05 §10.1 says "N > M", one stricter) |
| Cost growth | constant in the number of verifiers | proof grows linearly with N (`8 + 272 + 32·(N+1)` B when nothing else is hidden, plus a 48 B pseudonym); N fixed at issuance (-05 §7.1.1) |

### 4.3 What each login value hides (`pq-feasibility-report.md` §3, updated for Phase 1)

| Value sent at login | Hiding against an unbounded adversary |
|---|---|
| Leg A: `A'`, `Ā`, `d`, commitments, responses (incl. `sMs`) | perfect (statistical ≈ 2^-128 from 48-byte wide reduction) |
| Leg C: `P_bls`, `C_bj` (Pedersen), first-round points, `z_ρ`, `z_τ`, link ① | perfect (≈ 2^-128) |
| Leg C: `z_ms,i = k_ms,i + c_i·ms` over ℤ | **statistical, 2^-105 per repetition** (was 2^-88) |
| Groth16 proof | perfect zero-knowledge for a well-formed CRS (δ ≠ 0, checked by the e2e prover since Phase 1b) |
| `P`, `Nf` | computational (Poseidon); `Nf` is linkable within one domain by design |
| registryRoot, domainHash, nonce, challengeId, purpose, both challenges | independent of `ms`, or functions of other public values |
| revealed attributes | not hidden |

No value on the login path is hidden only by discrete log. The one such value off the path, the legacy G1
pseudonym, was removed in Phase 1c.

### 4.4 Why 128-bit `ms` (D1)

A two-limb 256-bit `ms` was costed:

- circuit: **22,184 constraints (+11.6%)**, measured by compiling `scratch/circuits/halp-auth-2limb.circom`
  with circom 2.2.3;
- a new zkey, ceremony and pin;
- two Leg C instances (≈ +1.5 KiB);
- about 25 files touched, 4–6 weeks.

It would remove the multi-target caveat, but a category-1 claim does not need it.

---

## 5. Phase 1: privacy hardening (implemented and tested, 2026-12-09)

### 5.1 Leg C hiding 2^-88 → 2^-105 (decision D4)

**The parameter conditions now enforced** (`crossgroup-bounded.ts`, `assertParams`):

1. **No-wrap:** `t + λc + λs + 1 ≤ 250`, so `z_ms < 2^250 < ℓ_bj ≈ 2^250.6`.
2. **Circuit bound (binding):** `2^(t+λc+λs+1) + 2^(B+λc) < ℓ_bj`, with `B = CIRCUIT_MS_BITS = 129`. B must equal
   the circuit's `Num2Bits(129)`.
3. **Challenge space:** `R·λc ≥ 128`.
4. `t ≤ 129`; otherwise honest provers would fail the circuit.

`maxLambdaS(t, λc) = 249 − t − λc`, so λs = 105 at t = 128, λc = 16. Every shipped parameter set sits at its
ceiling.

**What was removed.** The "extraction" condition `t + 2λc + λs + 1 ≤ 249` capped λs at 88. It belonged to a
standalone-extractor argument that never held, because of the rational-witness attack.

**The soundness argument now used.** The circuit gives a knowledge-sound opening `ms_bj < 2^129`. Two accepting
answers to one repetition then give `z − z' = Δc·ms_bj` over ℤ whenever condition 2 holds. So the integer in
`C_bj` equals the one in `P_bls`. Leg C **alone** stays ≈ 2^-8 sound, so it must never be accepted without the
SNARK.

**Fail closed.** `verifyAuth` now **requires** the SNARK's public commitment (`snarkCommitment`). Leg C is never
verified on its own.

| Set | Before | After | Size before → after | `z_ms` bits |
|---|---|---|---|---|
| `PARAMS_DEFAULT` | `{t:128, λc:16, λs:88, R:8}` | `{t:128, λc:16, λs:105, R:8}` | 1,552 → 1,568 B | 233 → 250 |
| `PARAMS_BALANCED` | `{t:128, λc:8, λs:104, R:16}` | `{t:128, λc:8, λs:113, R:16}` | 2,960 → 2,976 B | 241 → 250 |
| `PARAMS_CONSERVATIVE` | `{t:128, λc:1, λs:118, R:128}` | `{t:128, λc:1, λs:120, R:128}` | 22,560 → 22,688 B | 248 → 250 |

**Tests:**

- `test/crossgroup-bounded.test.ts` (15 checks):
  - every set satisfies conditions 1–3 and sits at its λs ceiling;
  - `PARAMS_DEFAULT` is 1,568 B;
  - the old extraction rule no longer rejects;
  - wrapping, circuit-bound violations, `t > 129` and too few repetitions are rejected;
  - boundary witnesses `ms = 0` and `ms = 2^128 − 1` verify;
  - out-of-range, negative and ℓ_bj-shifted responses are rejected, as are tampering, foreign commitments
    and wrong parameters.
- **New `test/legc-rational-witness.test.mjs`** (7 checks). It rebuilds the forgery at the old and the new
  parameters:
  1. `verifyCrossGroup` alone accepts it (≈ 2^-8 per first-round attempt). The test asserts this, to document
     the standalone weakness.
  2. `C_bj` and `P_bls` hold different integers (250 and 254 bits in the last run), far above 2^129.
  3. The circuit rejects the only opening the attacker knows.
  4. `verifyAuth` refuses to run Leg C without the SNARK commitment.

No abort can happen at the new parameters: an honest `z_ms < 2^249 + 2^144 < 2^250` always. The plan's
suggested e2e loop of 1,000 honest runs was therefore not added.

### 5.2 Prover-side CRS well-formedness check

The `VK_SHA256` pin cannot see δ1, which lives only in the zkey. With δ1 = identity, two proofs of one witness
share `A`: the proof's re-randomisation is lost.

- `vk-pin.ts`, `assertZkeyWellFormed(zkey)`:
  - reads δ1 ∈ G1 and δ2 ∈ G2 from the zkey header;
  - requires both to be valid curve points (noble's `assertValidity`) and not the identity;
  - requires `e(δ1, g2) = e(g1, δ2)`.

  The test also checks that the parsed δ2 equals the vk's δ.
- `circuits/scripts/export-keys.js` runs `snarkjs.zKey.verifyFromR1cs(r1cs, ptau, zkey)` and refuses to
  export on failure, or when there is no ptau file.
- `e2e-halp.mjs` calls `assertZkeyWellFormed` next to `assertZkeyPinned`, and adds the rejection case
  `malformedZkeyRefused`.

Tests:

- `test/vk-pin.test.mjs` (10 checks):
  - the real zkey passes;
  - δ1 = identity, δ2 = identity, a δ1 that fails the pairing check, δ1 off the curve, and a non-zkey are
    refused;
  - the pin alone does not notice a changed δ1;
  - **with δ1 = identity, two proofs of one witness share A**: the leak the check prevents.
- **New `test/export-keys-verify.test.mjs`** (5 checks): the real build verifies; δ1 = identity is refused;
  swapped A-query points pass the pin and δ checks but fail `verifyFromR1cs`; no ptau means refuse; nothing is
  exported on failure.

### 5.3 Legacy G1 pseudonym removed

`deriveNymKey`, `derivePseudonym`, `deriveContextPseudonym` and `getBasePseudonym` are gone. This was the only
value derived from `ms` and hidden by discrete log. It was never sent, but now the paper can say that no such
value exists.

- New master-secret blobs store only `{msBits, createdAt, version}`.
- Old blobs that carry a `pseudonym` field still load, and the field is ignored.
- `test/nym-key.test.ts` was deleted. `test/master-secret.test.ts` checks all of the above (10 checks).

### 5.4 Wording fixes

- `bench-pic.js` used to print "soundness 2^-128". It now prints the challenge space `2^(R·λc)`, then
  "standalone soundness 2^-R, system soundness via circuit range check" (2^-8 for the default set), the
  statistical ZK per repetition and the `z_ms` bound.
- `gen-paper-tables.mjs` speaks of the challenge space. Its table text gives system soundness 2^-128 only
  through the circuit's range check, and shows Leg C's standalone soundness in its own column.
- `HALP_SYSTEM_OVERVIEW.md` has the new Leg C rows and z bound.

### 5.5 Cost of Phase 1 (measured)

An interleaved old-versus-new run removes run-to-run drift (`scratch/bench-phase1-2026-12-09/legc-ab.json`):

| Set | Prove old → new (ms) | Verify old → new (ms) | n |
|---|---|---|---|
| default | 15.53 ± 0.45 → 15.51 ± 0.70 | 18.88 ± 0.48 → 18.94 ± 0.48 | 60 |
| balanced | 27.42 ± 0.45 → 27.48 ± 0.53 | 29.90 ± 0.60 → 30.00 ± 0.81 | 60 |
| conservative | 197.6 ± 2.5 → 197.1 ± 1.3 | 142.7 ± 3.3 → 143.2 ± 4.0 | 20 |

**Result:** no measurable time cost; +16 B per login (+128 B for the conservative set). The full before and
after login numbers are in §9.2.

---

## 6. Phase 2: CFRG BBS (-15) and Blind BBS (-05) on noble (implemented and tested, 2026-12-09)

### 6.1 Why it was built in-repo

Decision D2 makes Leg A a standard CFRG proof whose `ms` response also feeds Leg C. That needs the internal
random scalar `m~` of the hidden `ms`, *before* the challenge. CFRG libraries do not expose it. noble already
provides `hash_to_curve` and `expand_message_xmd`, so no dependency was added.

Ciphersuite: **BLS12-381-SHA-256 only**, `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_`.

Versions:

- `draft-irtf-cfrg-bbs-signatures-15` (19 Nov 2026);
- `draft-irtf-cfrg-bbs-blind-signatures-05` (30 Oct 2026, still the latest on datatracker on 2026-12-09).

The modules are not wired into HALP yet and not exported from `index.ts`; that is Phases 5–6.

### 6.2 `wallet-sdk/src/bbs-cfrg.ts` (BBS -15, 837 lines)

| Part | Functions (draft -15 section) |
|---|---|
| Hashing and generators | `expandMessage` (RFC 9380 §5.3.1), `hashToScalar` (§4.2.2), hash to G1 (RFC 9380 §8.8.1), `createGenerators` (§4.1.1, cached per api_id), `messagesToScalars` (§4.1.2), `calculateDomain` (§4.2.3), P1 (§7.2.2) |
| Keys | `keyGen` (§3.4.1), `skToPk` (§3.4.2) |
| Signatures | `coreSign` / `coreVerify` (§3.6.1–3.6.2; `e` is deterministic), `sign` / `verify` (§3.5.1–3.5.2); 80 B |
| Proofs | `proofInit` (§3.7.2), `proofChallengeCalculate` (§3.7.5), `proofFinalize` (§3.7.3), `proofVerifyInit` (§3.7.4), `coreProofGen` / `coreProofVerify` (§3.6.3–3.6.4), `proofGen` / `proofVerify` (§3.5.3–3.5.4); `272 + 32·U` B |
| Encodings | `serialize` (§4.2.5.1), signature and proof codecs (§4.2.5.2–4.2.5.5), `octetsToPubkey` (§4.2.5.6) |
| Randomness | `calculateRandomScalars` (§4.2.1): 48 random bytes mod r per scalar; `seededRandomScalars` / `mockedRandomScalars` (§8.1), for test vectors only |

### 6.3 `wallet-sdk/src/bbs-cfrg-blind.ts` (Blind BBS -05, 673 lines)

| Part | Functions (draft -05 section) |
|---|---|
| Messages | HASH or RAW messages (`messagesToScalars`, §5.1); `rawScalar(x)` carries HALP's `ms` as a raw 128-bit committed scalar |
| Commitment | `commit` / `coreCommit` (§4.1.1, §4.3.1), `coreCommitVerify` (§4.3.2), `deserializeAndValidateCommit` (§4.1.2), `calculateBlindChallenge` (§5.3); `112 + 32·M` B |
| Blind signing | `bCalculate` (§5.2), `finalizeBlindSign` (§4.3.3), `blindSign` (§4.2.1), `verifyBlindSign` (§4.2.2) |
| Proofs with committed disclosure | `coreProofInit`, `proofChallengeCalculate` (§5.4), `coreProofFinalize`, `coreProofVerify` (§4.3.4–4.3.5); `blindProofInit` / `blindProofChallenge` / `blindProofGen` / `blindProofVerify` (§4.2.3–4.2.4); codecs (§5.5.3–5.5.4); `8 + 272 + 32·U + 80·N` B |

In the proof size, U counts the signed scalars not disclosed in the clear (the prover blind included). N
counts the **committed disclosures**: messages shown only as Pedersen commitments `C_i = s_i·Y_0 + m_i·Y_1`
(Y_0, Y_1 from `"COM_DIS_" ‖ api_id`). The 8 bytes are the length prefix of the inner BBS proof.

Signed scalars, in order:

1. the issuer's L messages, on `H_1..H_L`;
2. the prover blind, on `Q_2`;
3. the holder's M committed messages, on `J_1..J_M`.

### 6.4 Design choices that matter for HALP

- **Split proof API with the nonces exposed (for D2).**
  - `proofInit` / `blindProofInit` return a state that already holds `m~_j` for every hidden index (prover
    blind and committed messages included).
  - The caller can read `m~_ms`, compute HALP's own first round, put it in `ph`, and only then ask for the
    challenge.
  - A test checks `m^_ms = m~_ms + ms·c` on a HALP-style credential.
- **Single-use state (G-10 carried over).**
  - The first finalize zeroes the secrets; a second finalize throws.
  - A test shows why: two answers from one state reveal the hidden messages (BBS) or the commitment
    randomness `s_i` (Blind).
- **Fail closed, stricter than the drafts:**
  - non-canonical point encodings are refused: noble 2.0.1 accepts an `x + p` encoding, so every decoded point
    is re-encoded and compared;
  - scalars must be in 1..r−1;
  - a RAW message must be below r;
  - a commitment's length must be exactly `112 + 32·M`, and a BBS proof inside a Blind proof `272 + 32·U`;
  - `secret_prover_blind ≠ 0`;
  - at most 1,024 signed scalars.
- **Constant-time where secrets are involved:** secret scalar multiplications use noble's constant-time path;
  only verification uses variable-time multi-scalar multiplication on public data.

### 6.5 Conformance testing

**BBS -15** (`test/bbs-cfrg.test.ts`, 31 checks). The vectors were copied by hand from the draft text into
`test/vectors/bbs-15-sha256.json`:

- P1, `hash_to_scalar`, the mocked random scalars, KeyGen/SkToPk, `messages_to_scalars` for the 10 messages,
  and the generators (Q_1, H_1..H_10);
- valid signatures `single`, `multi` and `noHeader`: domain, B and signature **byte-exact**;
- six invalid-signature vectors rejected: modified, extra, missing and reordered messages, wrong key, wrong
  header;
- proofs `single`, `allDisclosed`, `someDisclosed`, `noHeader` and `noPresentationHeader`:
  - **byte-exact** through `proofGen` and through the split API;
  - every intermediate the draft prints matches: r1, r2, e~, r1~, r3~, m~_j, T1, T2, domain, challenge.

**Blind BBS -05** (`test/bbs-cfrg-blind.test.ts`, 43 checks):

- Generators (Q_1, H_1..H_10; Q_2, J_1..J_5), both commitments and all five blind signatures are **byte-exact**
  against the -05 text (`test/vectors/bbs-blind-05-sha256.json`).
- **The -05 proof vectors print wrong challenges.** N is the number of committed disclosures (§6.3).
  - For N = 0 (cases 10.1.5.1–.8) the printed challenge omits the 8-byte N that the draft's own §5.4 hashes.
    The test shows the printed value is exactly §5.4 without N.
  - For N > 0 (10.1.5.9–.11) the printed challenge cannot be reproduced.
  - Given the printed challenge, every other proof byte matches.
  - Upstream kept the text: issue #47 of `cfrg/draft-irtf-cfrg-bbs-blind-signatures` says "always
    incorporate N". The fixtures were regenerated on 2–5 Nov 2026, after -05.
- **The corrected upstream fixtures match byte for byte.**
  - The 19 SHA-256 fixture files were fetched at upstream commit `56e54dd` (2026-12-04), with your OK.
  - They are stored unchanged in `test/vectors/cfrg-blind-fixtures-56e54dd/`, with `SOURCE.json` (commit,
    git blob hash and SHA-256 of each file). The test checks each file's git blob hash before parsing it.
  - All 11 proofs match, including the three with committed disclosures (N > 0): random scalars, A, Abar,
    Bbar, D, T1, T2, domain, C_i, C~_i, challenge and proof bytes.
  - The upstream generators, commitments and signatures are identical to -05's.
- **The checks catch wrong encodings.** Two bugs were injected into the compiled build (not the source):
  - reproducing the -05 bug (no N when N = 0) fails all 8 fixtures with N = 0;
  - swapping C and C~ in the challenge fails all 3 with N > 0.

### 6.6 Property tests

- **Tampering.** Every byte of a proof is changed in turn (its low bit flipped), and the first byte of each
  point also gets its three flag bits flipped. Every variant is rejected:
  - -15: a 464 B proof, 473 variants (464 + 3 points × 3 flag bits);
  - Blind: a 984 B proof with N = 4, 1,005 variants (984 + 7 points × 3 flag bits).
- **Strict decoding:** off-subgroup, uncompressed and non-canonical points; identity public key; scalars equal
  to 0, r, or s + r; signatures of the wrong length, with `e = 0`, `e = r` or `e + r`, or with `A` = identity;
  truncated, extended, empty, garbage or oversized proofs; length prefixes past the end.
- **Context binding:** a changed ph, header, public key, disclosed message, index set, issuer message count or
  disclosure map is rejected.
- **Unlinkability sanity check:** two fresh proofs of one signature share none of Abar, Bbar, D.
- **HALP-style round trip with fresh keys:**
  1. commit to `ms` as RAW;
  2. BlindSign, then VerifyBlindSign;
  3. a proof hiding `ms` exposes `m~_ms` before the challenge, with `m^_ms = m~_ms + ms·c`;
  4. a proof that discloses `ms` only as a commitment gives a `C_i` that reopens to `ms` with the randomness
     in `add_zkp_info` (the draft's hook for linking to another proof; never sent).

### 6.7 Draft issues found while implementing (`docs/pq-claim.md` §5.1)

**Paper note:** usable as a footnote on conformance. The most significant item is the wrong Blind -05 proof
challenges, confirmed by upstream's regenerated fixtures.

| Draft | Issue | Detail |
|---|---|---|
| Blind -05 | Wrong proof challenges (§6.5) | See §6.5 |
| Blind -05 | 10.1.5.8 reprints 10.1.5.5 | No trace and no blind disclosures given |
| Blind -05 | Calls the older BBS core API | ProofInit takes the random scalars, ProofFinalize takes e, `calculate_domain` takes Q_1 apart |
| Blind -05 | Mocked-scalar DSTs | They use the BBS `api_id`, not the blind one |
| Blind -05 | Missing checks | No range check on RAW messages; BlindSign does not check that `(length − 112)/32` is a whole number |
| Blind -05 | `signer_blind` unused | Defined (§1.4) but never used |
| Blind -05 | Generator numbering | Vectors count blind generators from J_0, the text from J_1 |
| Blind -05 | Unverified vectors | Appendix A says the -04 vectors were "not independently verified yet" |
| BBS -15 | KeyGen vector DST | Uses `api_id ‖ "KEYGEN_DST_"`, while the default is `ciphersuite_id ‖ "KEYGEN_DST_"` |
| BBS -15 | D.2.2.1 trace | Prints an empty T |
| per-verifier -05 | Built in Phase 3 | See §7.6 |

---

## 7. Phase 3: CFRG per-verifier pseudonyms (-05), the baseline (implemented and tested, 2026-12-09)

### 7.1 Why it exists

The CFRG standard pseudonym is the **baseline** for the crossover figure (plan Phase 4). HALP does not use it:

- HALP's `Nf`, `P` and circuit are unchanged;
- no HALP module imports it, and `index.ts` does not export it.

It runs on the same noble arithmetic as HALP (decision A5), so the comparison is fair.

Version: `draft-irtf-cfrg-bbs-per-verifier-linkability-05` (16 Nov 2026), BLS12-381-SHA-256 only, with
`api_id = BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_`.

### 7.2 `wallet-sdk/src/bbs-pseudonym.ts` (627 lines)

| Part | Functions (draft -05 section) |
|---|---|
| Issuance | `commitWithNym` (§7.1.1), `bCalculateWithNym` and `blindSignWithNym` (§7.1.2), `verifyFinalizeWithNym` (§7.1.3) |
| Pseudonym | `calculatePseudonym`, `pseudonymProofInit` (§8.3.1), `pseudonymProofVerifyInit` (§8.3.2), `combinedHeader`, `pseudonymToOctets` / `octetsToPseudonym` (§4.3) |
| Proofs | `coreProofInitWithNym`, `coreProofChallengeWithNym`, `coreProofFinalizeWithNym`, `coreProofGenWithNym` (§8.1); `proofWithPseudonymChallengeCalculate` (§9.1); `coreProofVerifyWithNym` (§8.2); `proofInitWithNym`, `proofChallengeWithNym`, `proofGenWithNym` (§7.2); `proofVerifyWithNym` (§7.3) |

How it works:

- **Signed scalars, in order:** the issuer's L messages, the prover blind, the holder's M committed messages,
  then the **N nym secrets**. The nym secrets are never disclosed or committed.
- **Issuance.** The holder commits to its share `prover_nyms` with a Blind BBS commitment of
  `112 + 32·(M + N)` B. The signer adds `signer_nym_entropy` to the last share:
  `nym_secrets[-1] = prover_nyms[-1] + signer_nym_entropy`.
- **Pseudonym** for a verifier's `context_id`, 48 B:
  - `OP = hash_to_curve_g1(context_id, api_id)`;
  - `z = hash_to_scalar(context_id, api_id ‖ "VECT_NYM_SECRETS")`;
  - `pseudonym = OP·Σ nym_i·z^i`.
- **Proof.** A Blind BBS proof whose challenge also covers `(pseudonym, Ut)`, with `Ut = OP·Σ m~_i·z^i` built
  from the nym secrets' own `m~`. Size: `8 + 272 + 32·U + 80·N_c` B, for U hidden scalars and N_c committed
  disclosures.
- **N is bound into the signature.** Signing, finalizing and proving all use `header ‖ I2OSP(N, 8)` (§11.2).
  A holder cannot later claim fewer nym secrets to get a second pseudonym for the same context.

Stricter than the draft (all fail closed):

- at least one nym secret everywhere;
- BlindSignWithNym refuses an empty commitment, an N above the number of committed scalars, and entropy 0;
- `context_id` must not be empty;
- a pseudonym must be canonical and neither the identity nor BP1;
- every Phase 2 check.

### 7.3 Conformance testing

`test/bbs-pseudonym.test.ts`, 45 checks. The vectors were copied by hand from the -05 text into
`test/vectors/bbs-nym-05-sha256.json` (79 KB). Each copied part and the whole file were SHA-256-checked
against the draft while copying.

- **Generators:** Q_1 and H_1..H_10 (`api_id`), Q_2 and J_1..J_6 (`"BLIND_" ‖ api_id`), Y_0 and Y_1
  (`"COM_DIS_" ‖ api_id`).
- **4 commitments** (M = 0 or 5, N = 1 or 10), plus the one printed with signature 13.1.5.7: byte-exact, with
  the prover blind, s~ and m~.
- **7 signatures:**
  - the domain under `header ‖ I2OSP(N, 8)`, B and the signature are byte-exact;
  - `verifyFinalizeWithNym` returns the printed `nym_secrets`.
- **16 proofs:** N = 1 in 13.1.6.1–11, N = 10 in 13.1.6.12–16, and 5 of them with committed disclosures.
  - T1, T2, Ut, domain, pseudonym, challenge and proof are **byte-exact**, through the split API and through
    `proofGenWithNym`;
  - `add_zkp_info` matches;
  - each proof verifies.

Unlike Blind -05, **every printed challenge is right**, so no upstream fixtures were needed.

### 7.4 Property tests

- **Same context, same pseudonym; another context, another pseudonym.**
  - The 11 printed proofs over one nym secret all show one pseudonym; the 5 over another nym vector show another.
  - Fresh proofs repeat the pseudonym with fresh proof bytes.
  - A proof verifies only under its own context and pseudonym, and two credentials never share a pseudonym.
- **N is bound by the header.**
  - From a 10-nym signature, a proof claiming N = 1, 5 or 9 would give a second pseudonym for the same context
    (a Sybil). Each fails, and so does the honest proof read as N = 9 or 11.
  - Control: the signer signs the same commitment with N = 1. The same scalars then give a valid 1-nym proof.
  - At issuance, one commitment signed with N = 1 and with N = 2 gives two signatures, each valid only for its
    own N.
- **Tampering.** Every variant is rejected:
  - each byte of a 1,304 B proof with N = 10 and 4 committed disclosures (1,325 variants, point flag bits
    included);
  - each byte of the pseudonym (51 variants), plus the identity, BP1, P1, the negated or doubled pseudonym and
    wrong encodings;
  - another context, ph, header, PK, issuer message count, disclosure map, disclosed message or
    `length_nym_vector`;
  - truncated, extended and empty proofs.
- **Nym secrets stay hidden.**
  - The prover cannot disclose or commit one.
  - A second finalize throws (G-10). A test shows why: two answers reveal the nym secrets, and with them the
    holder's pseudonym in every context.
- **Fresh issuance round trip** (N = 3, new keys): commit, blind sign, finalize, then proofs for two contexts.
  The pseudonym is 48 B; the proof, with 6 hidden scalars, is 472 B.
- **HALP untouched:** the module imports only the two Phase 2 files, and none of the other 20 `src` modules
  refers to it.

### 7.5 The quantum bound of the CFRG baseline

A quantum computer turns each pseudonym into its discrete log to the base: `y_j = f(z_j)`, where
`f(z) = Σ nym_i·z^i` has degree N − 1 and uniform coefficients.

- **Up to N contexts: perfectly unlinkable.** For k ≤ N contexts, the k values are uniform (the Vandermonde map
  is a bijection), so k pseudonyms of one holder look exactly like k different holders.
- **N + 1 contexts: linked.** The first N values fix f and predict the last one, so the link is certain.
- **N = 1, the common case:** two contexts already link.

Group 10 of the test checks this with the known exponents, for N = 1, 3 and 10.

**Paper note:** -05 §10.1 states the bound twice, as "N > M" and as "not more than N" contexts. The second is
exact, and `pq-claim.md` §3 now says N, not N − 1. The comparison for the paper:

- HALP: computational (Poseidon, Grover) hiding for an unlimited number of verifiers, at constant cost;
- CFRG: information-theoretic hiding for at most N verifiers, at a cost linear in N, with N fixed at issuance.

### 7.6 Draft issues found while implementing (`docs/pq-claim.md` §5.2)

| -05 section | Issue | What the code does |
|---|---|---|
| §7.1.2 | Creates one blind generator too many | Uses the Blind count, as the vectors do: the entropy goes on the last prover nym's J |
| §5 vs §8.3 | §5 gives no DSTs for `OP` and `z` | Uses §8.3's; only they reproduce the vectors |
| §10.1 | "N > M" vs "not more than N" | "not more than N" is exact (§7.5) |
| §8.2 | Names an undefined `CalculatePseudonym` | Defines `calculatePseudonym` from §8.3.1 |
| §7.1.3 | Typos | `prover_nym` for `prover_nyms`, step numbers restart, `nym_secret` vs `nym_secrets` |
| §13.1.2 | Generator labels | Prints "Q1" and J_0..J_5 for Q_2 and J_1..J_6 |
| §13 | Mocked-scalar DSTs | Use the BBS `api_id`, as in Blind -05 |
| §7.1.2, §8.1 | Missing checks | The default empty commitment puts the entropy on Q_2; there is no N ≥ 1 or N ≤ M check; entropy 0 is allowed. The code refuses all of these |

---

## 8. Test inventory (full suite, 2026-12-09)

Run order:

1. `npm run build` and `npx tsc -p tsconfig.test.json`;
2. every `_tbuild/test/*.test.js` and `test/*.test.mjs`;
3. `node e2e-halp.mjs`;
4. `tsc --noEmit` in verifier-, registry-, wallet- and issuer-service.

All pass. The counts are ✓ lines from the run after Phase 3 (2026-12-09), which left `git status` unchanged
apart from the new Phase 3 files.

| Test | Checks | Covers |
|---|---|---|
| `auth-orchestrator.test.ts` | 23 | Legs A + C under one challenge (Stage 4) |
| `babyjub-noble.test.ts` | 7 | Baby JubJub on noble equals circomlibjs |
| `bbs-noble.test.ts` | 15 | HALP BBS+ (Stage 1) |
| `blind-issuance.test.ts` | 7 | Blind BBS+ issuance (Stage 3) |
| `crossgroup-bounded.test.ts` | 15 | Leg C, Phase 1a parameters |
| `crossgroup-eq-bits.test.ts` | 13 | Bit-decomposition cross-group baseline (Stage 2) |
| `domain-binding.test.ts` | 11 | G-11 |
| `domain.test.ts` | 10 | G-12 canonical domains |
| `login-context.test.ts` | 6 | G-5 |
| `master-secret.test.ts` | 10 | G-3, Phase 1c |
| `nonce-reuse-extraction.test.ts` | 4 | Nonce-reuse PoC must fail (G-10) |
| `single-use-state.test.ts` | 4 | G-10 |
| `wire-format.test.ts` | 5 | G-6 |
| `bbs-cfrg.test.ts` | 31 | Phase 2, BBS -15 |
| `bbs-cfrg-blind.test.ts` | 43 | Phase 2, Blind -05 and the upstream fixtures |
| `bbs-pseudonym.test.ts` | 45 | Phase 3, per-verifier -05 vectors, N bound by the header, the quantum bound |
| `challenge-binding.test.mjs` | 8 | G-5 replay |
| `circuit-bounds.test.mjs` | 2 | G-7, R-1 (witness generation) |
| `domainhash-forgery.test.mjs` | 4 | G-11 |
| `domain-origin.test.mjs` | 8 | G-12 |
| `export-keys-verify.test.mjs` | 5 | Phase 1b |
| `issuance-policy.test.mjs` | 3 | R-2 option 1 |
| `legc-rational-witness.test.mjs` | 7 | G-7, Phase 1a |
| `registry-domains.test.mjs` | 10 | G-1, G-4 |
| `registry-root-failclosed.test.mjs` | 4 | G-8 |
| `restart-persistence.test.mjs` | 6 | G-4 |
| `self-revoke.test.mjs` | 7 | G-2, G-13 |
| `verifier-secrets.test.mjs` | 6 | G-9, admin key |
| `vk-pin.test.mjs` | 10 | R-3, Phase 1b |
| **Total** | **329** | 29 files |

**`e2e-halp.mjs` rejection cases (17):** each forged or mixed login must be rejected.

- spliced proofs: `spliceLegC`, `spliceLegA`, `foreignCbjRejected`;
- tampered public data: `publicValueTamper`, `foreignPublicSignalsRejected`;
- domain binding: `wrongDomainRejected`, `forgedDomainSnarkRejected`, `forgedDomainTranscriptRejected`;
- verifier context: `replayUnderNewChallengeRejected`, `wrongRegistryRootRejected`,
  `purposeMismatchRejected`, `wrongIssuerKeyRejected`;
- key checks: `unpinnedKeysRefused`, `malformedZkeyRefused`;
- nullifier aliasing: `aliasKeepsSameCbj`, `aliasYieldsNewNullifier`, `circuitRejectsAliasedMs`.

---

## 9. Numbers for the paper

### 9.1 Machine and software

| | |
|---|---|
| Hardware | 12th Gen Intel Core i5-1235U (12 logical CPUs), 15.3 GiB RAM |
| Software | Linux 7.0.0-44, Node v22.22.1, snarkjs 0.7.6, circom 2.2.3, `@noble/curves` 2.0.1, `@noble/hashes` 2.0.1, circomlibjs 0.1.7 |
| Threads | Legs A and C on one thread (noble). snarkjs's Groth16 prover uses its default worker pool (ffjavascript 0.2.63: one worker per logical CPU, so 12) |
| Settings | Leg C `PARAMS_DEFAULT`; 20-level tree; 1 revealed attribute; e2e with `RUNS=5`; benches run one after another; output to `BENCH_OUT_DIR=scratch/...` |

### 9.2 Login cost before and after Phase 1 (mean ± sd, n = 5)

Sources: `scratch/bench-baseline-2026-12-09/bench-results.json` and
`scratch/bench-phase1-2026-12-09/bench-results.json`.

| Component | Baseline (λs = 88) | After Phase 1 (λs = 105) |
|---|---|---|
| Issuance (blind issue + unblind) | 128.3 ± 13.5 ms | 124.0 ± 3.9 ms |
| Prove Legs A + C | 114.2 ± 11.4 ms | 107.8 ± 3.6 ms |
| Leg B witness generation | 56.6 ± 3.6 ms | 56.0 ± 1.5 ms |
| Leg B Groth16 prove | 620.1 ± 25.0 ms | 593.0 ± 14.7 ms |
| **Prover total** (Legs A + C, witness, Groth16 prove; issuance not included) | **791.0 ms** | **756.9 ms** |
| Verify Legs A + C | 99.4 ± 7.3 ms | 101.7 ± 7.3 ms |
| Groth16 verify | 11.2 ± 1.4 ms | 10.9 ± 1.7 ms |
| **Verifier total** | **110.7 ms** | **112.6 ms** |
| Sizes: Leg A / Leg C / Groth16 JSON | 656 / 1,552 / 1,387 B | 656 / 1,568 / 1,384 B |
| **Envelope** | **3,595 B** | **3,608 B** |

How to read it:

- Phase 1 does not touch Legs A or B.
- The prover-total difference comes from snarkjs run-to-run variance, not from Phase 1. The controlled A/B
  run (§5.5) shows Leg C unchanged.
- The Groth16 JSON size varies by a few bytes with the values.
- Shares after Phase 1 (`tables.log`): Legs A + C are 14.2% of the prover total and 90.3% of the verifier
  total; Leg C is 43.5% of the envelope.
- **Report the after-Phase-1 column** as the current system.

The verifier-only bench (`bench-verifier-results.json`; Groth16 n = 50, Legs A + C n = 20):

- baseline 94.7 ms (Groth16 10.0 ± 1.4; A + C 84.7 ± 2.0);
- after Phase 1 91.2 ms (Groth16 7.7 ± 0.9; A + C 83.4 ± 1.6).

### 9.3 Leg C parameter sets after Phase 1 (`bench-pic.json`, n = 5)

| Set | Prove | Verify | Size | Hiding per repetition |
|---|---|---|---|---|
| default `{128,16,105,8}` | 15.7 ± 0.6 ms | 19.5 ± 0.4 ms | 1,568 B | 2^-105 |
| balanced `{128,8,113,16}` | 29.7 ± 3.3 ms | 32.4 ± 2.1 ms | 2,976 B | 2^-113 |
| conservative `{128,1,120,128}` | 204.1 ± 3.7 ms | 148.7 ± 6.8 ms | 22,688 B | 2^-120 |

### 9.4 Leg C versus the bit-decomposition baseline (same run)

| Proof | Prove | Verify | Size |
|---|---|---|---|
| Leg C, default | 15.7 ms | 19.5 ms | 1,568 B |
| 250-bit bit-decomposition, noble port | 1,934.7 ± 38.2 ms | 3,321.9 ± 70.1 ms | 100,160 B |
| 250-bit bit-decomposition, circomlibjs (as shipped) | 12,698 ± 55 ms | 13,308 ± 118 ms | 100,160 B |

Ratios from this table:

- protocol effect (Leg C against the noble port): 123× prove, 171× verify, 64× size;
- library effect (circomlibjs against the noble port): 6.6× prove, 4.0× verify.

`gen-paper-tables.mjs` was run into the scratch copy only (`scratch/bench-phase1-2026-12-09/halp-eval-tables.tex`);
`paper/` is untouched. It does not read `bench-pic.json`. It reads the per-sample CSVs that `bench-emit-csv.mjs`
wrote in the same run (`data/`), whose means differ slightly (`tables.log`):

| | Prove | Verify |
|---|---|---|
| Leg C, default | 15.4 ms | 19.0 ms |
| Bit-decomposition, noble port | 1,917 ms | 3,310 ms |
| Bit-decomposition, circomlibjs | 12,945 ms | 13,438 ms |

From those, the generated table gives a protocol effect of 124× prove, 174× verify and 64× size, and a library
effect of 6.8× prove and 4.1× verify.

**Paper note:** take all numbers in one table from one source. `paper/halp-eval-tables.tex` is built from the
CSVs.

### 9.5 Not measured yet

- **CFRG pseudonym crossover.** Only a proxy exists: HALP's BBS+ prover with N + 1 hidden messages
  (`scratch/nym-proxy-estimate.mjs`). It suggests a size crossover near N ≈ 100. **Do not cite it as a
  measurement.** Phase 3 built the real baseline (§7); Phase 4 measures it.
- **CFRG BBS (Phase 2) and pseudonym (Phase 3) costs:** not benchmarked yet (Phase 4).
- **End-to-end HTTP latency:** needs Stage 6 (Phase 10).

---

## 10. What the paper can say now, and what it cannot

**Supported now** (code and tests above):

1. The post-quantum *computational* cross-verifier unlinkability claim of §4.2, with its four conditions, for
   the current system. Leg C is 2^-105 per repetition, and the e2e prover checks CRS well-formedness.
2. No login value is hidden only by discrete log.
3. Leg C alone is ≈ 2^-8 sound, which is demonstrated; system soundness comes from the circuit's
   `Num2Bits(129)`; the verifier never accepts Leg C without the SNARK.
4. An independent implementation of CFRG BBS -15 and Blind BBS -05 (BLS12-381-SHA-256 only), byte-exact
   against every -15 vector of that suite and against the corrected Blind fixtures. It reproduces the wrong
   challenges in the published -05 proof vectors, which upstream fixed in its fixtures after -05.
5. An independent implementation of CFRG per-verifier pseudonyms -05, the baseline, byte-exact against every
   §13.1 vector (N = 1 and N = 10), with N bound by the header. Its exact quantum bound is N contexts (§7.5).
6. The security fixes of §3, as protocol details and hardening.
7. The measured costs of §9.2–9.4, with the machine stated.

**Not yet** (needs later phases):

- "standard BBS credentials", or CFRG-compatible issuance or Leg A (Phases 5–6);
- the crossover figure against CFRG pseudonyms (Phase 4);
- soundness from a multi-party ceremony (Phase 9): the current zkey comes from a **single-party development
  setup**;
- HTTP end-to-end latency (Phase 10);
- a written hiding proof and simulator tests (Phase 7).

**Never:**

- "everlasting" unlinkability;
- post-quantum soundness or revocation;
- "Leg C soundness 2^-128" for Leg C alone;
- "perfect" hiding without the ≈ 2^-128 wide-reduction caveat;
- "2^64 for every holder at once" (state the per-target cost and the multi-target bound).

---

## 11. Open items

- **Nothing above is committed** except what §1 marks as committed. Commits happen only when you ask.
- Plan Phases 4–11 are not started (`docs/pq-migration-plan.md` §2).
- Stage 6 HTTP login is not wired. When it is:
  - the SDK prover must call `assertZkeyPinned` and `assertZkeyWellFormed`, as `e2e-halp.mjs` does;
  - wallet-service `/authenticate` must derive the domain with `loginDomain` (G-12).
- R-2 option 2 (identity-bound `ms`) is a spec, not code.
- The CFRG modules support SHA-256 only, are not exported from `index.ts`, and are not benchmarked.
- Only the Blind BBS SHA-256 fixtures were fetched. The -15 and per-verifier fixtures were not.
- The Phase 1 numbers are in `scratch/bench-phase1-2026-12-09/`. `paper/halp-eval-tables.tex` and
  `eval_figures/` were not regenerated; that needs your OK.

---

## 12. Where things are

| What | Path |
|---|---|
| Leg C (Phase 1a) | `wallet-sdk/src/crossgroup-bounded.ts` |
| Login orchestration, transcript, `verifyAuth` / `verifyLogin` | `wallet-sdk/src/auth-orchestrator.ts` |
| VK pin and CRS check (R-3, Phase 1b) | `wallet-sdk/src/vk-pin.ts`, `circuits/scripts/export-keys.js` |
| Master secret at rest (G-3, Phase 1c) | `wallet-sdk/src/master-secret-manager.ts` |
| CFRG BBS -15 / Blind BBS -05 (Phase 2) | `wallet-sdk/src/bbs-cfrg.ts`, `wallet-sdk/src/bbs-cfrg-blind.ts` |
| CFRG per-verifier pseudonyms -05 (Phase 3) | `wallet-sdk/src/bbs-pseudonym.ts` |
| Test vectors | `wallet-sdk/test/vectors/bbs-15-sha256.json`, `bbs-blind-05-sha256.json`, `bbs-nym-05-sha256.json`, `cfrg-blind-fixtures-56e54dd/` |
| Circuit | `circuits/halp-auth.circom` (`HalpAuth(20, 129)`) |
| End-to-end harness and benches | `wallet-sdk/e2e-halp.mjs`, `bench-pic.js`, `bench-verifier.mjs`, `bench-emit-csv.mjs`, `gen-paper-tables.mjs` |
| Benchmark outputs | `scratch/bench-baseline-2026-12-09/`, `scratch/bench-phase1-2026-12-09/` |
| Claim, plan, analysis | `docs/pq-claim.md`, `docs/pq-migration-plan.md`, `docs/pq-feasibility-report.md` |
| Security fixes | `docs/defect-remediation-plan.md`, `HALP_SYSTEM_OVERVIEW.md` |
