# HALP: what is implemented and tested (record for the paper)

Date: 2026-12-09. Repository: commit `f869553` plus uncommitted work (§1). Updated 2026-12-17 on top of
`d525cba`: Leg B moved to BLS12-381 (§13). Updated 2026-12-26: Leg C replaced by method A1 (§18).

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
13. Leg B on BLS12-381 (2026-12-17)
14. G-14 and G-15 (2026-12-23) · 15. Crossover benchmark (2026-12-23) · 16. Smaller circuits (2026-12-23) ·
    17. Ban model A (2026-12-23) · 18. Leg C replaced by committed-input Groth16, A1 (2026-12-26)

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
| Leg B curve study (BN254 → BLS12-381) | committed (`d525cba`) | `docs/leg-b-curve-migration.md` |
| **Leg B on BLS12-381**: circuit, Poseidon, Jubjub, Leg C, services, dev-only key, benches, docs (**new circuit build and new dev zkey**) | **uncommitted**, 2026-12-17 | §13 |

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
`SHA-256("HALP_SNARK_BIND_V1" ‖ transcript) mod p_BN254`. *Since the BLS12-381 port (§13):* mod ℓ_J and
mod q.

| Leg | What it proves | Size (bench configuration) |
|---|---|---|
| **A** (BBS+ proof, CDL16 style) | Possession of an issuer signature with `ms` hidden; its response `sMs` for `ms` is shared with Leg C (link ①) | 656 B |
| **B** (Groth16 on BN254, circuit `HalpAuth(20, 129)`; on BLS12-381 since 2026-12-17, §13) | `C_bj` opens to `ms` with `Num2Bits(129)`; `Nf = low252(Poseidon(ms, domainHash))`; `P = Poseidon(ms, nonce, domainHash)`; `Nf` is not in the domain's 20-level indexed Merkle tree of bans | ≈ 1,385 B as snarkjs JSON with the 8 public signals (1,695 B on BLS12-381) |
| **C** (bounded-response cross-group equality, `crossgroup-bounded.ts`) | `P_bls = ms·G + τ·H` on BLS12-381 G1 and `C_bj = ms·G + ρ·H` on Baby JubJub (Jubjub since §13) commit to the **same integer** `ms`; R = 8 repetitions | 1,568 B (1,552 B before Phase 1) |

Circuit facts:

- 19,879 constraints: 13,159 non-linear and 6,720 linear (`pq-feasibility-report.md` §5). On BLS12-381:
  19,837 (13,125 + 6,712), §13.
- Hermez powers of tau, 2^16. On BLS12-381: a dev-only ptau of our own, 2^15 (§13.2).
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
   (it was Q·2^-85 at λs = 88; 8·2^-106 = 2^-103 at λs = 106 since §13). Random scalars are 48 bytes reduced mod q, so "perfect" means ≈ 2^-128.
3. **Well-formed proving key.** Groth16 hides the witness for any CRS with δ ≠ 0, whoever ran the setup. The
   e2e prover checks this (Phase 1b), and the Stage 6 SDK prover must do the same. The ceremony is about
   soundness, not privacy.
4. **Poseidon.** There is no published quantum analysis of circomlib BN254 Poseidon as a PRF (since §13:
   Poseidon over the BLS12-381 scalar field; the same holds); Grover is assumed to be the best attack.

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
- **Report the after-Phase-1 column** as the current system. *Since 2026-12-17 the current system is the
  BLS12-381 port:* its numbers, next to a BN254 rerun from the same day, are in §13.3 (a column added here
  would compare runs eight days apart).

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
  - the SDK prover must prove through `openPinnedProver` (pin, δ check and a self-check of every proof,
    G-15, §14), as `e2e-halp.mjs` does;
  - wallet-service `/authenticate` must derive the domain with `loginDomain` (G-12).
- R-2 option 2 (identity-bound `ms`) is a spec, not code.
- The CFRG modules support SHA-256 only, are not exported from `index.ts`, and are not benchmarked.
- Only the Blind BBS SHA-256 fixtures were fetched. The -15 and per-verifier fixtures were not.
- The Phase 1 numbers are in `scratch/bench-phase1-2026-12-09/`. `paper/halp-eval-tables.tex` and
  `eval_figures/` were not regenerated; that needs your OK.
- Since the BLS12-381 port (§13): the key is dev-only until the R-3 / Phase 9 ceremony, which now includes
  a phase 1 of our own; the paper's tables and prose still describe BN254 and Baby JubJub (§13.6 lists the
  statements); `registry-service/package.json` still lists circomlibjs and ffjavascript, which nothing
  there imports any more.

---

## 12. Where things are

Since 2026-12-17 (§13) also:

| What | Path |
|---|---|
| Jubjub (replaces Baby JubJub) | `wallet-sdk/src/jubjub-noble.ts` |
| Poseidon over q and its constants | `wallet-sdk/src/poseidon-hash.ts`, `wallet-sdk/src/poseidon-constants-bls12381.ts`, generator `circuits/scripts/gen-poseidon-constants.mjs` |
| circomlib for BLS12-381 | `circuits/vendor/circomlib-bls12381/` (fork of 2.0.5, `circomlib-2.0.5.diff`) |
| Dev-only setup and its record | `circuits/scripts/trusted-setup.js`, `circuits/build/setup-provenance.json` (copied next to the keys) |
| Poseidon reference vectors | `wallet-sdk/test/vectors/hadeshash-208b5a16/` |
| Tests added by the port | `wallet-sdk/test/groth16-bls12381.test.mjs`, `jubjub-noble.test.ts`, `poseidon-bls12381.test.mjs`, `circomlib-bls12381.test.mjs` (§13.5) |
| Benchmark outputs and logs | `scratch/bench-bn254-baseline-2026-12-17/`, `scratch/bench-bls12381-2026-12-17/` (setup, export and suite logs in its `logs/`) |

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

---

## 13. Leg B on BLS12-381 (implemented and tested, 2026-12-17)

**Why.** On 2026-12-06 the Ethereum Foundation advised treating BN254 as insecure. The study, its options
and the prototype are in `docs/leg-b-curve-migration.md` (committed in `d525cba`). This section records the
port itself, done in the study's order: §3 circuit, §4 TypeScript, §5 Leg C, §6 setup, §9 docs.

**Status.** Uncommitted. The key in `circuits/build/` is a **dev-only** single-party key; the R-3 / Phase 9
ceremony was not run. LegoGroth16 (study §8) is out of scope. `paper/` is unchanged (§13.6).

### 13.1 What changed

| Part | Before (BN254) | After (BLS12-381) | Where |
|---|---|---|---|
| SNARK field | p ≈ 2^253.6 | q = `0x73eda753…00000001` ≈ 2^254.86 | `circuits/build-circuit.sh`, `build-circuit.ps1`, `circuits/package.json` (`--prime bls12381`, no `-l node_modules`) |
| Poseidon | circomlib / circomlibjs, BN254 constants | the reference generator's constants over q for t = 2..17 (`x5_255_3`, `x5_255_5` are the published instances); one generator writes the circom file and the TS file, whose SHA-256 a test pins | `circuits/scripts/gen-poseidon-constants.mjs`, `wallet-sdk/src/poseidon-constants-bls12381.ts`, `wallet-sdk/src/poseidon-hash.ts` (noble Poseidon, circomlib convention) |
| circomlib | stock 2.0.5 from `node_modules` | vendored fork with the study's diff: Poseidon constants over q; 255-bit `Num2Bits_strict`, `AliasCheck`, `Bits2Num_strict`; `CompConstant` over q; Jubjub `BabyAdd`, `BabyCheck` | `circuits/vendor/circomlib-bls12381/` (`circomlib-2.0.5.diff`, `README.md`, `COPYING`) |
| Embedded curve of `C_bj` | Baby JubJub, ℓ_bj ≈ 2^250.60; `H_jub` not reproducible | Jubjub, ℓ_J ≈ 2^251.86; `G_J`, `H_J` = Zcash GroupHash of "G", "H" (personalization `HALP_PC_`), recomputed at load | `wallet-sdk/src/jubjub-noble.ts` (replaces `babyjub-noble.ts`); the circuit's `BASE_G`, `BASE_H` |
| Circuit | 19,879 constraints; blinding factor `Num2Bits(253)`; 254-bit `Num2Bits_strict` on the nullifier hash | **19,837** (13,125 non-linear + 6,712 linear), 19,856 wires, same statement, `HalpAuth(20, 129)`; blinding factor `Num2Bits(252)` (ℓ_J < 2^252); 255-bit `Num2Bits_strict` (the stock 254-bit one rejects 2^254/q ≈ 55% of honest users: every hash ≥ 2^254, ≈ 45%, and through its AliasCheck constant those in (q − 1 − 2^254, 2^254), ≈ 10%) | `circuits/halp-auth.circom`, `circuits/build/` |
| Leg C | `L_BITS = 250`; λs = 105 / 113 / 120 | `L_BITS = 251`; λs = 106 / 114 / 121 (sizes unchanged: 1,568 / 2,976 / 22,688 B); the circuit-bound condition caps λc at 122; transcript label `HALP_CROSSGROUP_V3`; the global challenge is reduced mod ℓ_J | `wallet-sdk/src/crossgroup-bounded.ts` |
| Bits baseline | noble and circomlibjs backends | noble only (circomlibjs has no Jubjub); `NBITS = 250` kept so the OR-proof count matches the earlier baseline; protocol and `HALP_CROSSGROUP_V1` transcript unchanged | `wallet-sdk/src/crossgroup-eq-bits.ts` |
| Verifier challenges | uniform below p (254-bit mask) | uniform below q (255-bit mask, rejection sampling; acceptance ≈ q/2^255 ≈ 0.91) | `verifier-service/src/services/challenge-manager.ts` |
| Registry tree | circomlibjs Poseidon | `PoseidonHash` from wallet-sdk; the empty-leaf and zero hashes are recomputed, so a registry starts fresh; replaying a pre-port log fails with that hint | `registry-service/src/services/indexed-merkle-tree.ts`, `domain-registry.ts` |
| VK pin, CRS check | bn128 zkey header (n8q = 32), bn128 pairing | refuses any zkey that is not over BLS12-381 (n8q = 48, q = BLS12-381 Fp); the δ check uses the BLS12-381 pairing | `wallet-sdk/src/vk-pin.ts` |
| Setup | Hermez BN254 ptau + one phase-2 contribution | single-party **dev-only** BLS12-381 ptau (power 15) + one phase-2 contribution, every contribution named "HALP DEV-ONLY …"; `setup-provenance.json` (`devOnly: true`, hashes) | `circuits/scripts/trusted-setup.js` |
| Export | copies keys after `verifyBuild` | also refuses a non-BLS12-381 vk; reads the dev ptau (or `PTAU=`); copies `setup-provenance.json` next to the keys | `circuits/scripts/export-keys.js` |
| Harness and benches | circomlibjs Poseidon and babyjub inline | `PoseidonHash` and `jubjub-noble`; the e2e reads the constraint count from the r1cs and the curve from the vk | `wallet-sdk/e2e-halp.mjs`, `bench-pic.js`, `bench-verifier.mjs`, `bench-emit-csv.mjs`; `gen-paper-tables.mjs` (two curve labels follow the data; prose unchanged) |
| Other | `randomScalar` 32 B; security comment ~126 bits | `randomScalar` 48 B mod q; "~117–120-bit security by current estimates" for BLS12-381 | `wallet-sdk/src/crypto-utils.ts` |

### 13.2 The dev key

Sources: `circuits/build/setup-provenance.json` (copied to `scratch/bench-bls12381-2026-12-17/logs/`, with the setup, export and test logs).

- Phase 1: `pot_bls12381_dev-only.ptau`, power 15, one contribution and a beacon, both named DEV-ONLY;
  sha256 `158d8593…c0c7bf`.
- Phase 2: one contribution, named DEV-ONLY; `halp-auth_final.zkey` sha256 `6ced9765…03d7fa`.
- `snarkjs zKey.verifyFromR1cs` passed in the setup and again in `export-keys.js`.
- **`VK_SHA256 = 68512d2fbc7f3a1d3328b45508ae4fb25ec55c9fd92ae9d105d9f1754c0a718c`**, in
  `wallet-sdk/circuits/` and `verifier-service/circuits/verification_key.sha256` (tracked) and in
  `circuits/build/` (ignored). The BN254 pin was `8ae640da…f5ff3c3`.
- The whole setup took 5 min 49 s on the machine of §9.1 (`logs/trusted-setup.txt`). Its first run made the same
  kind of key but crashed while writing the provenance (snarkjs's `package.json` is not in its `exports`);
  the fix is in `trusted-setup.js` and the key in use comes from the second, complete run
  (`logs/trusted-setup.first-run-crashed-after-verify.txt`).
- Proving key size: 10,038,181 B (BN254, `git cat-file -s HEAD:circuits/build/halp-auth_final.zkey`) →
  14,245,898 B (BLS12-381). The prepared ptau is 56,627,305 B and stays untracked (`circuits/build/` is
  ignored).

### 13.3 Measured: BN254 against BLS12-381, same day, same machine

Both columns were run on 2026-12-17 with the same runner, one bench after another, with nothing else from
this session running (§9.1 hardware). The 1-minute load at the start was 1.30 and 1.35 (`run-info.txt`); before the
BLS12-381 run the 5-minute load was 4.87, left from the key setup and the key tests that had just finished.
Its spreads are no wider than the BN254 run's (Groth16 prove sd 18.5 against 22.9 ms). The BN254 column is the tree at
`d525cba` before the port; the BLS12-381 column is the ported tree with the dev key. Sources:
`scratch/bench-bn254-baseline-2026-12-17/` (A) and `scratch/bench-bls12381-2026-12-17/` (B).

**Composed login, `e2e-halp.mjs`, `RUNS=5`** (mean ± sd, ms; file `bench-results.json` in A and B):

| | BN254 | BLS12-381 | Ratio |
|---|---|---|---|
| Constraints | 19,879 | 19,837 | ×1.00 |
| Leg B witness generation | 55.8 ± 0.7 | 62.1 ± 3.6 | ×1.11 |
| **Leg B Groth16 prove** | **615.0 ± 22.9** | **878.3 ± 18.5** | **×1.43** |
| Legs A + C prove | 109.1 ± 4.3 | 106.5 ± 1.6 | ×0.98 |
| **Prover total** | **779.9** | **1,046.8** | **×1.34** |
| **Leg B `groth16.verify`** | **11.1 ± 1.2** | **11.9 ± 0.8** | ×1.07 |
| Legs A + C verify | 104.1 ± 10.2 | 100.0 ± 6.1 | ×0.96 |
| **Verifier total** | **115.3** | **111.8** | ×0.97 |
| Issuance (one-time) | 127.0 ± 4.3 | 126.0 ± 2.9 | ×0.99 |
| **Leg B proof + public signals (snarkjs JSON)** | **1,384 B** | **1,695 B** | +311 B |
| Leg A / Leg C (canonical) | 656 / 1,568 B | 656 / 1,568 B | — |
| **Envelope** | **3,608 B** | **3,919 B** | +311 B |
| Rejection cases | 17 / 17 | 17 / 17 | — |

Proof size on the wire, computed from the encodings (not measured): a compressed Groth16 proof is
2 G1 + 1 G2 = 128 B on BN254 and 192 B on BLS12-381; the 8 public signals are 32 B each on both
(q < 2^255). So 384 B → 448 B in binary, against the snarkjs JSON (decimal strings) of 1,384 → 1,695 B above.

**Verifier alone, `bench-verifier.mjs`** (one valid login verified repeatedly; `bench-verifier-results.json`,
`bench-verifier.stdout.txt` in A and B):

| | BN254 | BLS12-381 |
|---|---|---|
| **Groth16 verify, n = 50** | **9.41 ± 1.92 ms** | **9.23 ± 0.98 ms** |
| `verifyAuth` (Legs A + C), n = 20 | 94.6 ± 6.2 ms | 84.9 ± 1.4 ms |
| Total cryptographic verification | 104.0 ms | 94.2 ms |

Groth16 verification costs the same on both curves (within one sd). Legs A and C do not change with the
port; their difference is run-to-run variance (the BN254 run has the larger sd).

**Leg B alone, `bench-emit-csv.mjs`** (witness + prove, fixed witness, n = 50; `data/snark_latency.csv`
in A and B): 702.6 ± 75.8 ms → 951.8 ± 57.0 ms (×1.35).

**Leg C, `bench-pic.js`** (n = 5 per point; `bench-pic.json` in A and B). Leg C moved from Baby JubJub to
Jubjub; on the same noble arithmetic its cost is unchanged within noise:

| Point | BN254 / Baby JubJub: prove, verify | BLS12-381 / Jubjub: prove, verify | Size |
|---|---|---|---|
| default `{128,16,105→106,8}` | 16.1 ± 0.8, 20.0 ± 1.0 ms | 16.4 ± 1.1, 20.9 ± 3.4 ms | 1,568 B |
| balanced `{128,8,113→114,16}` | 28.3 ± 0.3, 30.8 ± 0.4 ms | 27.6 ± 0.3, 30.4 ± 0.4 ms | 2,976 B |
| conservative `{128,1,120→121,128}` | 206.5 ± 7.2, 146.5 ± 7.0 ms | 201.4 ± 4.7, 143.5 ± 3.3 ms | 22,688 B |
| bits, 250-bit, noble | 2,031 ± 85, 3,447 ± 98 ms | 1,961 ± 23, 3,359 ± 12 ms | 100,160 B |
| bits, 250-bit, circomlibjs | 12,864, 13,963 ms | — (no Jubjub in circomlibjs) | 100,160 B |

Protocol effect (bounded default against the noble bits baseline): 126× prove, 173× verify, 64× size on
BN254 and 119×, 160×, 64× on BLS12-381 (`bench-pic.stdout.txt` in A and B); the two differ by the noise of
n = 5.

### 13.4 Decisions made while porting

- **The registry starts fresh.** Its empty-leaf and zero hashes are Poseidon over q now, so a log written
  before the port cannot be replayed. `domain-registry.ts` says so when a replay fails at the first
  record, instead of only reporting a root mismatch.
- **The bits baseline keeps `NBITS = 250`** (Jubjub would allow 251), so its OR-proof count and size
  (100,160 B) match the earlier baseline. Its circomlibjs backend is gone; `init('circomlibjs')` throws and
  names the BN254 file with its last measurement.
- **Leg C's transcript label is now `HALP_CROSSGROUP_V3`.** The encoding of `C_bj` changed (Jubjub,
  Zcash encoding), so a V2 transcript can never be confused with a V3 one.
- **`export-keys.js` and `vk-pin.ts` refuse BN254 keys** (vk `curve` ≠ `bls12381`, zkey n8q ≠ 48), so a
  stale key cannot be exported, pinned or proved with.
- **`gen-paper-tables.mjs`:** only the Leg B curve label and the embedded-curve name in the Table VII
  caption follow the data. The prose is unchanged (§13.6).
- **Line endings.** Four files that are CRLF in the repository (`build-circuit.ps1`, `circuits/package.json`,
  `trusted-setup.js`, `poseidon-hash.ts`) are kept CRLF.

### 13.5 Tests

Full suite on 2026-12-17, 17:49–17:56, after the benches, in the order of §8. It covers `npm run build` and `tsc -p tsconfig.test.json`,
every `_tbuild/test/*.test.js` and `test/*.test.mjs`, then `tsc --noEmit` in verifier-, registry-, wallet- and
issuer-service. **32 files, 359 checks (✓ lines, counted as in §8), none failed. The four services type-check
with no output.** `e2e-halp.mjs` ran in the bench run (`RUNS=5`, 17 / 17 rejection cases, `e2e.stdout.txt` in B)
and once before it (`logs/e2e-first-login-RUNS1.txt`). Logs: `scratch/bench-bls12381-2026-12-17/logs/suite/`.

Against the inventory of §8 (329 checks in 29 files):

| Test | §8 | Now | What changed |
|---|---|---|---|
| `babyjub-noble.test.ts` | 7 | — | removed with `babyjub-noble.ts` |
| `jubjub-noble.test.ts` (new) | — | 8 | Jubjub's parameters; `G_J`, `H_J` from GroupHash, coordinates pinned; arithmetic against a naive affine implementation; Zcash encoding round trips; the order-2 point flagged; off-curve, overlong and non-canonical inputs refused |
| `poseidon-bls12381.test.mjs` (new) | — | 8 | the two generated constant files are pinned and regenerate byte for byte; the authors' `x5_255_3` and `x5_255_5` vectors (`test/vectors/hadeshash-208b5a16/`, the file downloaded with your OK on 2026-12-13, copied unchanged, with `SOURCE.json`); known answers; differs from BN254; `PoseidonHash` against the reference |
| `circomlib-bls12381.test.mjs` (new) | — | 4 | the fork's 255-bit `Num2Bits_strict`, `AliasCheck` and `CompConstant` over q (stock 2.0.5 compiles silently and rejects 105 of 200 random elements, ≈ 55% expected); Jubjub `BabyAdd`, `BabyCheck` |
| `groth16-bls12381.test.mjs` (new) | — | 9 | the dev key (vk, pin, δ, n8q = 48, provenance labelled DEV-ONLY); proof points in the G1 and G2 subgroups; a user with hash ≥ 2^254 proves; each public signal + 1, the unmasked nullifier and nullifier + q rejected; two sessions do not mix |
| `circuit-bounds.test.mjs` | 2 | 10 | rewritten for the BLS12-381 circuit: the build equals a fresh compile; vendored includes only; the generators; honest witnesses (11 of 20 with hash ≥ 2^254); both alias ranges; tampering, including a BN254-Poseidon pseudonym |
| `crossgroup-eq-bits.test.ts` | 13 | 12 | Group 8 compared the circomlibjs and noble backends. It now checks the baseline's Jubjub commitments against `jubjub-noble` and the circuit, and that `init('circomlibjs')` is refused |
| `export-keys-verify.test.mjs` | 5 | 6 | a BN254 (`bn128`) verification key is refused |
| the other 25 files | 302 | 302 | same checks; 13 of these files were edited for the port (Jubjub, Poseidon over q, challenges below q, the BLS12-381 key), the other 12 are unchanged |
| **Total** | **329** (29 files) | **359** (32 files) | |

### 13.6 What needs your decision

**Paper prose (not changed; needs your OK).** `paper/halp-eval-tables.tex` is generated by
`wallet-sdk/gen-paper-tables.mjs`; the scratch copy from the BLS12-381 run is
`scratch/bench-bls12381-2026-12-17/halp-eval-tables.tex`. Its tables are correct for BLS12-381, but this
prose in the generator still describes BN254 and Baby JubJub:

| Generator line | Says | On BLS12-381 |
|---|---|---|
| 221 (operating-points caption) | ℓ_bj; ceiling λs = 249 − t − λc | ℓ_J; 250 − t − λc |
| 289 ("Why it is expensive") | Baby JubJub, ℓ_bj ≈ 2^250.60 | Jubjub, ℓ_J ≈ 2^251.86 |
| 322, 333 ("Concretely") | no-wrap ≤ 250; λs ≤ 249 − t − λc | ≤ 251; λs ≤ 250 − t − λc |
| 343 (rational witness) | a discrete log on Baby JubJub | on Jubjub |
| 354 ("Why a 128-bit secret is free") | BLS12-381 gives roughly 126-bit security | published estimates: about 117–120 bits |
| 363–373 ("A soundness gap") | both Baby JubJub generators; 2^253/ℓ_bj ≈ 5.3; removes 21,918 − CONSTRAINTS constraints | Jubjub; the 253-bit history is BN254's; the subtraction now mixes the BN254 pre-fix count with the BLS12-381 count |
| 383 (LegoGroth16) | "an engineering migration off BN254 … future work" | the migration is done; LegoGroth16 is still future work |
| `tab:pic-comparison` caption | describes an "as shipped (circomlibjs)" row | that row no longer exists on Jubjub |

Also not regenerated without your OK: `paper/halp-eval-tables.tex` and `eval_figures/`.

**Ceremony.** The dev key must not be deployed. The R-3 / Phase 9 ceremony now runs phase 1 too
(`docs/defect-remediation-plan.md` §5); it needs your OK and the contributors you choose.

### 13.7 Open items from the port

Noticed while porting, not changed:

- `registry-service/package.json` still lists circomlibjs and ffjavascript; nothing in `registry-service/src`
  imports them since the port.
- The tracked `circuits/build/halp-auth_1.zkey` (5.9 MB, the BN254 intermediate) and
  `powersOfTau28_hez_final_16.ptau` (the Hermez LFS pointer) belong to the BN254 setup. Removing them from
  the repository is your call.
- `trusted-setup.js` names its phase-1 intermediates `circuits/build/pot_0.ptau`, … and deletes them at the
  end, which deletes the tracked empty `pot_0.ptau`. The behaviour predates the port; the file was restored
  from HEAD after the run.
- `verifier-service/src/services/snark-verifier.ts`: for a proof passed as a non-JSON string, `parseProof` (a demo
  stub, not changed) cuts 64-hex-digit coordinates; a BLS12-381 coordinate has 96, so such a proof is rejected.
  Nothing passes one: the routes verify through the SDK with `getVerificationKey()`, and the vk-pin test passes
  proof objects.
- `wallet-sdk/test/investigation/phase1-defects.mjs` loads the deleted `dist/babyjub-noble.js`. It is the
  historical script of commit `1d08511` and was left as it is.
- The commit will carry the dev key: `halp-auth_final.zkey` grows from 10.0 MB to 14.2 MB, and `circuits/build/`
  and `wallet-sdk/circuits/` each track a copy.

---

## 14. G-14 and G-15: two defects from the full review (fixed and tested, 2026-12-23)

Found in a read-only review of the whole system on 2026-12-23, each first shown with a working attack,
then fixed the same day on the BLS12-381 port (this worktree, uncommitted). `main` (BN254) still has
G-14; it never had the G-15 prover. Rows: `HALP_SYSTEM_OVERVIEW.md` §8. Source of every number below:
`scratch/fix-g14-g15-2026-12-23/`.

### 14.1 G-14: non-membership through an empty registry slot

- **Defect.** `NonMembershipProof` accepts a low leaf (low = 0, next = 0, idx = 0) as "end of the list"
  for any nullifier > 0. The registry filled every unused slot with `Poseidon3(0,0,0)`, the hash of exactly
  that leaf. A banned holder used the first unused slot, its siblings and that leaf, and got a Groth16
  proof that **verified** against the current root (real registry tree, dev key). Only the verifier's
  registry lookup (`auth-checks.ts`, step 6) refused the login. So the SNARK did not enforce revocation,
  and the paper could not say it did.
- **Fix.** `registry-service/src/services/indexed-merkle-tree.ts`: every empty node, leaf or subtree, is
  the field element 0 (`EMPTY_NODE`). An empty slot would need a Poseidon3 preimage of 0. The real head
  leaf (0, next, idx) at index 0 is a stored leaf and is unaffected. No circuit or key change.
- **Side effects.** The empty-tree root is now the all-zero-sibling root that `e2e-halp.mjs` and the circuit
  tests compute, so those runs now prove against the registry's real empty root. Every root changed, so an
  audit log written before the fix cannot be replayed: `DomainRegistry.open` refuses it (message updated),
  as it already did for BN254 logs.
- **Test.** `wallet-sdk/test/registry-empty-slot.test.mjs` (6 checks): empty-tree root and `DomainRegistry`
  agree with the zero-sibling root; empty slots and subtrees are 0; an honest un-banned proof verifies; the
  registry refuses a witness for the banned nullifier; the (0,0,0) leaf at unused slots 4, 5, 11 and
  2^20 − 1 is rejected by the circuit; **positive control:** under the old encoding of the same leaves the
  forged proof verifies. The review's PoC, rerun against the fixed registry, now fails at
  `halp-auth.circom:363` (`nonMembership.root === registryRoot`; `old-poc-empty-leaf-after-fix.txt`).

### 14.2 G-15: a proving key that passes both key checks but tags `ms`

- **Defect.** `assertZkeyPinned` covers the verification key and `assertZkeyWellFormed` covers δ1 and δ2.
  Neither covers the proving key's query sections. Replacing the L entry of `masterSecret` (wire 9, entry 0
  of zkey section 8) by another valid point keeps the vk and δ, so both checks pass. Every proof then has
  C' = C + ms·E: it fails `groth16.verify`, but
  T = e(C', δ2)·e(α1, β2)·e(vk_x, γ2) / e(A, B) = e(E, δ2)^ms is a static tag from public data. In the
  PoC, one holder had the same T at `bank.example` and `shop.example`, and a second holder a different one.
  Whoever supplies a wallet's zkey could link all its logins, with no assumption broken.
  `docs/pq-claim.md` condition 3 said δ ≠ 0 was enough; it is corrected.
- **Why the fix is complete.** If a proof verifies under the pinned vk, C is fixed by A, B and the public
  inputs; A and B are uniform when δ1, δ2 are well-formed. So a proof that verifies carries nothing about
  the witness, whatever the rest of the proving key holds.
- **Fix.** `wallet-sdk/src/vk-pin.ts`: `openPinnedProver(zkey, pin)` exports the zkey's vk, checks it
  against the pin and checks δ once; `prove(witness)` runs `groth16.prove`, then `groth16.verify` under
  that vk, and throws `VkPinError` without returning the proof if it fails. The module comment that said
  δ alone made privacy setup-independent is rewritten. `e2e-halp.mjs` proves through it and adds the
  rejection case `taggingZkeyRefused` (18 cases now). `gen-paper-tables.mjs` counts the self-check as
  prover time (result files without it count 0).
- **Test.** `wallet-sdk/test/zkey-query-tamper.test.mjs` (4 checks): keys with a tampered L or H section
  pass both key checks; positive control without the self-check (raw snarkjs): proofs fail verification
  and T links holder A across two domains and separates holder B, while the honest key gives T = 1;
  `openPinnedProver` refuses both tampered keys and returns no proof; the honest key's proof is returned
  and verifies.
- **Still open.** The Stage 6 wallet prover must prove through `openPinnedProver` (§11). The benchmark
  harnesses (`bench-emit-csv.mjs`, `bench-verifier.mjs`) still call `groth16.prove` directly: they measure
  the primitive and send nothing.

### 14.3 Measured cost (`RUNS=5`, n = 5, same machine as §9.1)

| | mean ± sd |
|---|---|
| Leg B self-check (`groth16.verify` in the prover) | **12.7 ± 2.2 ms** |
| Leg B Groth16 prove | 903.0 ± 38.1 ms |
| Leg B witness | 57.7 ± 1.1 ms |
| Legs A + C prove | 104.5 ± 0.6 ms |
| **Prover total** (with the self-check) | **1,077.9 ms** |
| Verifier total | 101.1 ms |
| Envelope | 3,919 B (unchanged) |

The self-check adds about 1.2% to the prover. Compared with the 2026-12-17 run (§13.3: 1,046.8 ms, 111.8 ms)
this is a different day, so the other differences are run-to-run noise, not an effect of the fixes. The
regenerated tables (`halp-eval-tables.tex` in the same folder) were not copied to `paper/`.

### 14.4 Tests

Full suite on 2026-12-23 after both fixes: `npm run build`, `tsc -p tsconfig.test.json`, every compiled
`test/*.test.ts` and every `test/*.test.mjs`, then `tsc --noEmit` in the four services. **34 files, 369 checks,
none failed; the four services type-check.** `e2e-halp.mjs` `RUNS=5`: 18 / 18 rejection cases. Against §13.5
(359 checks in 32 files): the two new files add 6 + 4 checks; no other file changed its count.

---

## 15. Crossover benchmark against CFRG per-verifier pseudonyms (Phase 4, 2026-12-23)

`wallet-sdk/bench-nym.mjs` (plot: `plot-nym.py`). Files: `scratch/bench-nym-2026-12-23/` (`RESULTS.md`,
`bench-nym.json`, `bench-nym.csv`, `bench-nym.png`, per-step logs). Same machine as §9.1, powersave governor,
medians of 15 logins. Not committed; no paper file was touched.

### 15.1 What is compared

- **CFRG "repo"**: `src/bbs-pseudonym.ts` (draft -05) as it is, one scalar multiplication at a time.
- **CFRG "msm"**: the same code with its two multi-exponentiation functions replaced by noble's Pippenger in
  a temporary copy of `dist/`. Variable time, so it flatters CFRG. Byte-identical to "repo" for the same
  randomness (checked at N = 10 and 200 before timing).
- **HALP**: `e2e-halp.mjs`, pinned to one core with single-threaded snarkjs (`bench-single-thread.mjs`), and
  on all 12 logical CPUs (snarkjs' default).
- Both sign the same 9 attributes and reveal one.

### 15.2 Results (one core unless said)

| N | CFRG msm prove / verify | CFRG repo prove / verify | CFRG login |
|---|---|---|---|
| 1 | 55 / 50 ms | 102 / 61 ms | 648 B |
| 10 | 61 / 53 ms | 153 / 78 ms | 936 B |
| 100 | 123 / 85 ms | 677 / 263 ms | 3,816 B |
| 200 | 182 / 114 ms | 1,316 / 476 ms | 7,016 B |
| 1000 | 556 / 300 ms | 5,824 / 2,041 ms | 32,616 B |
| **HALP, one core** | **4,703 / 111 ms** | | **3,922 B** (2,672 B in binary) |
| HALP, 12 threads | 1,082 / 107 ms | | |

- **Proving: CFRG msm is faster than HALP at every measured N**, including against HALP on 12 threads. CFRG
  repo is faster than HALP on one core up to N ≈ 800.
- **Verifying:** HALP is faster from N ≈ 190 (msm) or N ≈ 22 (repo).
- **Login size:** HALP is smaller from N ≈ 103 (≈ 63 with a binary Groth16 proof). Not library-bound.
- **Issuance** (one-time): HALP 122 ms; CFRG msm 72 ms (N = 1) to 1.1 s (N = 1000).
- HALP's one-core prover is 4.5 s of Groth16 out of 4.7 s.

### 15.3 What this changes

- "About 1 s" holds only with 12 threads. The result files and the paper-table generator said
  "single-threaded JavaScript" for the whole run; both now record the snarkjs thread count. The committed
  `paper/halp-eval-tables.tex` still says it.
- **"No limit on the number of sites" is not a strong argument by itself.** CFRG with N = 1000 proves in
  0.56 s, verifies in 0.30 s and sends 33 KB, and its quantum privacy is stronger in kind up to N. What HALP
  keeps: no N to choose at issuance (going past N silently breaks CFRG), and a smaller, faster-to-verify login
  at large N.
- Library caveat: both sides are JavaScript/WebAssembly. Native libraries were not measured.

### 15.4 Two repository defects found on the way

- snarkjs loads its own older ffjavascript, which clears the cached curve engine on load, so a single-threaded
  engine has to be built with that copy (`bench-single-thread.mjs`).
- `circuits/build/verification_key.sha256` and `setup-provenance.json` were never added to git
  (`.gitignore` has `build/`, the other files there were force-added). After the merge the working checkout
  held the stale BN254 pin, so `e2e-halp.mjs` refused to prove. The local copies were refreshed from
  `wallet-sdk/circuits/`; the repository itself still needs the two files added. A fresh clone of `3f5a8db`
  otherwise fails `export-keys-verify`, `groth16-bls12381`, `vk-pin` and the e2e (all other tests pass; with
  the two files the e2e passes its 18 rejection cases).
- *Later on 2026-12-23:* those two files were added to git with ban model A (§17).
- A third file is missing from git: `circuits/build/pot_bls12381_dev-only.ptau` (56 MB), which
  `export-keys-verify` and `export-keys.js` need to verify the committed dev key. It existed only in the port's
  worktree; a copy was put in the main checkout on 2026-12-23. Regenerating it would not match the committed
  zkey.


---

## 16. Smaller circuits: how fast could HALP prove? (2026-12-23)

`scratch/cp-snark-2026-12-23/run.mjs` (results: `RESULTS.md`, `results.json`). Throwaway dev keys on
`pot_bls12381_dev-only.ptau`; no repository code changed. Medians of 15 runs.

| Design | Constraints | Prove, 1 core | Prove, 12 threads | Verify | Login (binary) |
|---|---|---|---|---|---|
| Today | 19,837 | 4.70 s (4.40 s summed from parts) | 1.08 s | 111 ms | 2,672 B |
| Option A: no in-circuit tree | 7,288 | 1.79 s | 499 ms | 112 ms | 2,640 B |
| Option A + commit-and-prove | 1,125 | 574 ms | 225 ms | 86 ms | 1,136 B |

- **The last row is not an implementation.** It is the sum of measured parts: Leg A, a two-point Pedersen
  commitment with its sigma proof, and witness + Groth16 + self-check of a circuit with only the two Poseidon
  hashes. A commit-and-prove system (e.g. LegoGroth16) is another library with its own speed.
- **Even that does not prove faster than CFRG** (MSM variant: 556 ms at N = 1000, 182 ms at N = 200, one
  core). At N = 1000 the two are equal within noise.
- It does win clearly on size (1,136 B constant; CFRG passes it at N ≈ 14) and verification (N ≳ 101).
- **Design consequences, not worked through:** Leg C and Jubjub disappear (the cross-group binding with them);
  `ms` is no longer limited to 128 bits, so it could be a full scalar and the per-target Grover cost of
  `pq-claim.md` §1 would go from about 2^64 to about 2^127. Both the soundness and the privacy argument would
  have to be written for the new construction.

## 17. The ban check moved out of the circuit (ban model A, 2026-12-23)

The circuit proved that `Nf` was not in a per-domain indexed Merkle tree. `Nf` was public in the same login,
so the proof hid nothing the verifier did not already see. It is gone: the verifier looks `Nf` up.

### 17.1 What changed

| | Before | Now |
|---|---|---|
| Circuit | `HalpAuth(20,129)`, 19,837 constraints, 8 public / 45 private inputs | `HalpAuth(129)`, **7,288** constraints, 7 public / 2 private inputs |
| `Nf` | low 252 bits of `Poseidon(ms, domainHash)` | `Poseidon(ms, domainHash)` |
| Challenge, transcript, public signals | carry `registryRoot`; `HALP_AUTH_V2` | no root; `HALP_AUTH_V3`; circuit id `halp-auth-v2` |
| Registry | indexed Merkle tree per domain, roots in the audit log | set per domain; same signed writes and hash-chained log |
| Wallet | needs a non-membership witness from the registry | makes no registry request |
| Verifier, step 6 | `Nf` not used **and** root current | `Nf` not in this domain's list |
| Dev key (`VK_SHA256`) | `68512d2fbc7f…` | `9deeab841a67…` (same dev-only ptau, single contributor) |

Removed: `registry-service/src/services/indexed-merkle-tree.ts`, `routes/merkle-proof.ts`,
`test/registry-empty-slot.test.mjs` (G-14 cannot occur without a tree) and
`test/registry-root-failclosed.test.mjs`. G-8 and R-1 no longer apply in their old form.

### 17.2 What now rests on the verifier

The SNARK no longer enforces revocation. A banned holder **can** build a valid proof. Three rules in
`auth-checks.ts` / `auth-orchestrator.ts` replace the constraint, all covered by `test/ban-check.test.mjs`:

1. **Fail closed.** Unreachable, slow (2 s), non-200, non-JSON, or an answer whose `used` is not a boolean →
   503, no login. Without the type check, `{}` would have read as "not banned".
2. **One spelling.** Public signals and package field elements must be < q. `Nf + q` is the same field element
   but is not in the list; it is refused by the parser, `verifyLogin`, snarkjs and `canonicalNullifier`.
3. **The value comes from the verified public signals**, not from anything the client says separately.

Behaviour that differs:

- A banned holder now reaches the verifier and gets `403 revoked` (before: the wallet could not prove).
- A ban applies to challenges already issued, and no longer makes other holders' challenges stale.
- A challenge can be issued while the registry is down; the login is then refused at verification.
- **Nothing carries over.** Nullifiers changed (no mask) and keys changed. A registry audit log written by the
  tree design is refused at start, so that old bans are not lost silently.

### 17.3 Tests and checks

All 16 TypeScript test files and 17 `.mjs` scripts pass; e2e passes its 18 checks (the registry-root
rejection case is replaced by `nullifierPlusQRejected`); the four services typecheck. Registry and verifier
were also run as separate processes: a self-revoke over HTTP banned the holder, the next one got
`403 revoked`, a stopped registry gave `503`, the ban survived a restart, and an old-format log stopped the
registry from starting.

### 17.4 Measured

`wallet-sdk/bench-nym.mjs`, results in `scratch/bench-nym-option-a-2026-12-23/` (i5-1235U, medians of 15
logins, load 1.6 → 2.9). "Before" is the tree design, `scratch/bench-nym-2026-12-23/` (§15), same machine and day.

| | Before | Now |
|---|---|---|
| Prove, one core | 4,703 ms | **1,814 ms** |
| Prove, 12 snarkjs threads | 1,082 ms | **535 ms** |
| Groth16 prove alone, one core / 12 threads | 4,499 / 897 ms | 1,620 / 350 ms |
| Verify, one core | 111 ms | 116 ms (unchanged within noise) |
| Login, binary / as serialised | 2,672 / 3,922 B | 2,640 / 3,841 B |
| Proving key (wallet downloads it) | 14.2 MB | 5.2 MB |

- The figures match the estimate of §16 (1.79 s, 499 ms).
- **Against CFRG per-verifier pseudonyms the conclusion of §15 stands.** The MSM variant still proves faster at
  every N up to 1000 (552 ms at N = 1000, one core, against HALP's 1.81 s). HALP wins on login size from
  N ≈ 63 (binary) or 101 (as serialised) and on verification from N ≈ 208. Against the unmodified repo CFRG,
  HALP now also proves faster from N ≈ 301.
- The verify column does not include the ban lookup: an HTTP round trip from the verifier to the registry,
  which the tree design needed too.
- The paper tables and `eval_figures/` were not regenerated. `gen-paper-tables.mjs` had one sentence computed as
  `21918 − constraints`; it would now have claimed the range check saved 14,630 constraints, so it is fixed to
  the figure it meant (2,039).

---

## 18. Leg C replaced by a committed-input Groth16 proof (method A1, 2026-12-26)

Branch `a1-migration` from `ban-model-a` (`2c26b6a`), committed as `bb3063f`. Full report with test tables, the
retired-test table and how to rerun: [docs/a1-migration.md](a1-migration.md). Decision:
[docs/leg-c-decision.md](leg-c-decision.md); security argument: [docs/leg-c-checks.md](leg-c-checks.md) §5.

### 18.1 What changed

| | Before (§17) | Now |
|---|---|---|
| Login | Leg A + Leg B (opens a Jubjub commitment `C_bj`) + Leg C (cross-group proof, 1,568 B) | Leg A + Leg B with `ms` as a **committed public input** + the **D-link**: `D = ms·IC_ms + v·δ1`, `T_D`, `z_v` (128 B), answered with Leg A's own response for `ms` |
| Circuit | `HalpAuth(129)`, 7,288 constraints, 7 public / 2 private, `Num2Bits(129)` | `HalpAuth()`, **1,125** constraints, 6 public / 0 private `[pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret]` |
| Groth16 at the website | snarkjs verify with `publicSignals` | `e(A,B) = e(α1,β2)·e(IC_0 + Σx_i·IC_i + D, γ2)·e(C',δ2)`; the wallet sends `C' = C − v·G1`, never `C` or `publicSignals` |
| Transcript | `HALP_AUTH_V3` | `HALP_AUTH_V4` ‖ `VK_SHA256_D1` ‖ … ‖ `D` ‖ `T_D` ‖ … |
| Key pin | `VK_SHA256` | **`VK_SHA256_D1`** (vk + δ1); `VK_SHA256` alone is refused. Key checks at both ends: γ2 = g2, δ1 valid and tied to δ2, IC_ms ≠ 0, two δ1 readers agree |
| `ms` | 128 bits | uniform mod q (D1 changed by the user on 2026-12-26); secrets stored as `msBits = 128` still log in |
| Dev key | `VK_SHA256 9deeab84…` | `VK_SHA256 75c2e5be…`, `VK_SHA256_D1 cefd12b0…` (single-party dev setup, same ptau) |

Removed: `wallet-sdk/src/{crossgroup-bounded,crossgroup-eq-bits,jubjub-noble}.ts` and their tests,
`test/legc-rational-witness.test.mjs`. Added: `wallet-sdk/src/groth16-committed.ts`,
`test/committed-groth16.test.mjs`, `test/ms-leak.test.mjs`. G-7 is closed by removal.

### 18.2 Measured (same machine and day, medians of 15 after one warm-up; `docs/a1-migration.md` §4)

| | Before | Now |
|---|---|---|
| Prove, one core | 1,784 ms | **544 ms** |
| Prove, 12 snarkjs threads | 497 ms | **215 ms** |
| Verify, one core (without parse) | 112 ms | **80.6 ms** |
| Login, binary / JSON | 2,640 / 3,841 B | **1,136** / 2,653 B |
| Proving key | 5.2 MB | 0.79 MB |

Against CFRG per-verifier pseudonyms with MSM (one core), HALP now proves faster from N ≈ 991 (before: not up to
1,000), verifies faster from N ≈ 90 (before 188), and sends less from N ≈ 14 in binary (before 63). At N = 3,000
and 5,000 CFRG proves in 1.39 s and 2.08 s (scratch copy with the message cap raised).

**Paper note.** Do not claim the committed-input technique as new: it is Crescent's, and the D-link is the
zk-creds pattern (`docs/related-work-study.md`). Do not call HALP faster than CFRG in general: it is cheaper
only above the crossovers above. The paper tables, `eval_figures/` and the scripts that build them
(`bench-pic.js`, `bench-emit-csv.mjs`, `gen-paper-tables.mjs`, which still load the removed Leg C modules) are
not updated (step 10 of `leg-c-decision.md` §7).

### 18.3 Tests

31 test files pass (33 before: four Leg C files retired, two added); e2e passes its 22 rejection cases (18 before)
and logs in with a full-size secret and with a hand-written 128-bit stored secret. The four services typecheck.
Counts per file and the retired-test table: `docs/a1-migration.md` §3.

---

## 19. Daily IDs: one ID per website per day (2026-12-26)

Branch `daily-ids` from `a1-migration` (`bb3063f`), committed as `a3ac1bb`. Full report: [docs/daily-ids.md](daily-ids.md).

### 19.1 What changed

| | Permanent ID (default, unchanged) | Daily ID (new) |
|---|---|---|
| ID | `Nf = Poseidon(ms, domainHash)` | `Nf_day = Poseidon(ms, contextHash)`, `contextHash = Poseidon(TAG_DAILY, domainHash, day)` |
| Setting at the verifier | `VERIFIER_ID_SCOPE` absent or `permanent` | `VERIFIER_ID_SCOPE=daily` |
| Wallet, before proving | domain from the origin | the same, then: day from its own clock (5 minutes of grace at midnight), ID type pinned per website |
| Verifier's expected value | from its domain | from its domain and the day in its **challenge record** |
| Bans | registry, permanent | verifier's own store, one file per day, deleted 10 minutes after the day ends |
| Circuit, zkey, `VK_SHA256`, `VK_SHA256_D1`, transcript label `HALP_AUTH_V4`, wire format v2 | — | the same, byte for byte |

`NullifierManager.deriveNullifier` hashed the domain with `hashString`, so its result matched no login; it now calls the
canonical functions. No login used it. It also printed 25 digits of the session nonce; removed.

### 19.2 Measured (i5-1235U, medians of 15 after one warm-up, one benchmark at a time)

Source of the HALP numbers: `scratch/daily-ids/measure/halp-{1core,12threads}/bench-results.json`
(`timings_ms`, `timings_daily_ms`).

| | Permanent, one core | Daily, one core | Permanent, 12 threads | Daily, 12 threads |
|---|---|---|---|---|
| Prove | 551 ms | **556 ms** | 226 ms | 222 ms |
| Verify (without parse) | 88.8 ms | **83.7 ms** | 83.1 ms | 82.8 ms |
| Before the proof (`loginTarget`, `P`, `Nf`) | 1.9 ms | 3.7 ms | 1.1 ms | 1.8 ms |
| Website's expected hash | 0.2 ms | 0.6 ms | 0.2 ms | 0.6 ms |
| Login, binary / JSON | 1,136 / 2,653 B | the same | | |

CFRG per-verifier pseudonyms with MSM, one core, N = sites × days, scratch copy with `MAX_MESSAGES` = 8,192. Source:
`scratch/daily-ids/measure/cfrg-{year,month}/cfrg.json`.

| | N | Prove | Verify | Login | Issuance (median of 5) |
|---|---|---|---|---|---|
| One credential a year, 3 sites | 1,095 | 659 ms | 352 ms | 35,656 B | 1,303 ms |
| 10 sites | 3,650 | 1,654 ms | 843 ms | 117,416 B | 3,274 ms |
| 12 sites | 4,380 | 1,899 ms | 963 ms | 140,776 B | 3,737 ms |
| New credential every month, 3 sites | 93 | 120 ms | 83 ms | 3,592 B | 219 ms, 12 a year |
| 10 sites | 310 | 252 ms | 148 ms | 10,536 B | 476 ms, 12 a year |
| 12 sites | 372 | 279 ms | 162 ms | 12,520 B | 531 ms, 12 a year |

**Paper note.** Daily IDs alone are not an argument that HALP proves faster: with a monthly credential CFRG proves faster up
to about 30 sites used every day. What stays is constant cost, a smaller login, faster verification, no issuer contact, and
no guess of N. N matters only against a later quantum computer (`docs/pq-claim.md` §3).

### 19.3 Tests

33 test files pass (31 before, all 31 with their 377 checks still there), 432 checks in all: `daily-ids.test.ts` 22,
`daily-login.test.mjs` 30, 3 more in `ms-leak.test.mjs`. e2e passes its 22 rejection cases and 9 daily cases. The four
services typecheck. Source: `scratch/daily-ids/{baseline,after-code,final}/suite/`.

## 20. The whole evaluation rerun in one go; old results removed (2026-12-27)

The user asked to rerun and recheck every evaluation so that HALP can be compared with other systems, and to remove all
earlier benchmark results.

**Pipeline.** `evaluation/run-all.sh` runs, one step at a time on one machine: the full test suite as a gate
(`evaluation/run-suite.sh`), `bench-nym.mjs` (CFRG repo + msm for N = 1 … 1,000, and HALP's `e2e-halp.mjs` on one core and
12 threads, 15 logins each), `bench-verifier.mjs` (50 runs, one core), the new `bench-scale.mjs` (login cost against
L = 8 … 128 signed messages and 1 … 31 shown, one core), CFRG msm at N = 2,000 / 3,000 / 5,000 and at N = sites × 31 /
× 365. `bench-nym.mjs` got `VARIANTS` and `CFRG_MAX_MESSAGES` (cap lifted in its temporary copy only).
`gen-paper-tables.mjs` was rewritten for A1 (7 tables, markdown + LaTeX) and `evaluation/plot_figures.py` replaces
`eval_figures/halp_eval_figures.py` (4 figures). Removed: `bench-pic.js`, `bench-emit-csv.mjs` (both measured Leg C),
`plot-nym.py`.

**Run.** 2026-12-27 03:48–04:09 (+06:00), i5-1235U, Node 22.22.1, governor powersave, load 1.2–1.9, code at `a3ac1bb` plus
the uncommitted doc and bench changes. Suite: 33 files passed, 432 checks; e2e: 22/22 rejection cases, 9/9 daily cases.
Source of every number: `evaluation/results/` (`tables/RESULTS.md`).

| | One core | 12 threads |
|---|---|---|
| Wallet proveAuth | 550 ms [530–564] | 219 ms [211–242] |
| Website verifyLogin (no parse) | 85.6 ms [77.7–95.1] | 81.1 ms |
| Website checks alone, 50 runs | 81.4 ms [77.7–88.9] | — |
| Issuance | 121 ms | 121 ms |
| Login | 1,136 B binary, 2,653 B JSON | same |

Against CFRG msm (one core): HALP proves faster from N ≈ 962 (was 991), verifies faster from N ≈ 98 (was 90), sends less
from N ≈ 14 (binary). Daily IDs at 10 sites: 2.9× faster than CFRG with a yearly credential (was 3.0×), 2.3× slower than
CFRG with a monthly one (was 2.2×). New: the login grows by 32 B per hidden message, and prove / verify grow from
538 / 80 ms at L = 8 to 1,243 / 434 ms at L = 128 (only Leg A depends on the credential).

**Removed** (moved to the desktop Trash; tracked files are also in git at `a3ac1bb`): `wallet-sdk/bench-*.json`,
`eval_figures/`, `paper/halp-eval-tables.tex`, `image/PERFORMANCE_EVALUATION/`, the benchmark-only `scratch/` folders
(`bench`, `bench-baseline-2026-12-09`, `bench-bls12381-2026-12-17`, `bench-bn254-baseline-2026-12-17`,
`bench-nym-2026-12-23`, `bench-nym-option-a-2026-12-23`, `bench-phase1-2026-12-09`, `bls12381-legb-timing-2026-12-13`,
`gen-dryrun-1d`, `fix-g14-g15-2026-12-23`, `legc-ab.cjs`, `nym-proxy-estimate.mjs`) and the benchmark files inside
`scratch/{a1-migration,daily-ids,leg-c-checks,leg-c-decision,cp-snark-2026-12-23,bls12381-legb-port-2026-12-13}`
(their prototypes, tests and suite logs stay). **Earlier sections of this record cite those files; their numbers are
historical.** The Leg C measurements (§18, `docs/leg-c-decision.md` §3) cannot be rerun, because the Leg C code is gone.

## 21. FAB added to the evaluation; everything rerun (2026-12-28)

Report: `docs/fab-comparison.md`; plan: `docs/fab-comparison-plan.md`.

- New: `evaluation/fab/` (`setup.sh` fetches FAB at `52d4066` and applies `patches/`; `native/` Rust harness and tests;
  `circom/` FAB's relations on our stack and their tests), `wallet-sdk/bench-fab.mjs`, 6 tables, `fig_fab`.
- `run-all.sh` now also builds, tests and measures FAB. It needs a Rust toolchain (pinned: 1.101.0) and takes about an hour.
- Run: 2026-12-28 06:54-07:52 (+06:00), kernel 7.0.0-56. Suite: 33 files, 432 checks; e2e 22/22 and 9/9; FAB 7/7 and 8/8.
- HALP and CFRG msm are within a few percent of §20 (HALP one core: prove 546 ms, verify 85.8 ms). The run
  of §20 is kept in `evaluation/results-2026-12-27/`.
- No change to HALP's code, circuit or keys.

## 22. zk-promises added to the evaluation (2026-12-29)

Report: `docs/zk-promises-comparison.md`.

- New: `evaluation/zkpromises/` (`setup.sh` fetches the code at `1fa9628` and applies `patches/`; `native/` Rust harness and
  tests; `snark/` the authors' circuits on snarkjs), `wallet-sdk/bench-zkpromises.mjs`, 5 tables, `fig_zkpromises`.
- `run-all.sh` now also builds, tests and measures zk-promises (about 15 minutes for the setup the first time, 20 minutes to
  measure). `gen-paper-tables.mjs` needs these results, so it no longer runs on `evaluation/results-2026-12-27/`.
- Run: 2026-12-29 02:19-02:39 (+06:00), added to the results of 2026-12-28 without rerunning them. HALP measured again in
  that session: prove 557 ms (546 before), verify 87.6 ms (85.8). Tests: 8/8.
- The 1-minute load was 6.5 when it started, left over from the key build, and fell afterwards.
- No change to HALP's code, circuit or keys.
- Same day: the authors' archive (Zenodo 14728077, md5 checked) tested in `evaluation/zkpromises/archive/`, outside
  `run-all.sh`. Its circuits have exactly the sizes of the paper's Table 2, and the six gaps are there too. Tests: 8/8.
