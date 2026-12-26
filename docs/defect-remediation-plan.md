# HALP defect remediation plan (G-1 … G-10, R-1 … R-3)

Started 2026-12-07 on top of commit `1d08511`. Source of truth for the design: `HALP_SYSTEM_OVERVIEW.md`.
Phase 1 reproductions: `wallet-sdk/test/investigation/phase1-defects.mjs` (drives the current code;
prints one verdict per item).

## 1. Phase 1 — what the code actually does

| Item | Status | Evidence | Real impact / interactions |
|---|---|---|---|
| G-1 | **CONFIRMED** + extra bug | `registry-service/src/routes/nullifier-check.ts:70-113`: no auth, no audit. The tree keys nullifiers by **string** (`indexed-merkle-tree.ts` `nullifierIndex`), so `"0x…UPPER"` of an existing value is accepted as a **second leaf with the same value**, and `/check` with a leading-zero-stripped spelling says `used=false`. One global tree for all domains; 2^20 capacity anyone can fill | Anyone who saw a nullifier (public in every login) bans that user; tree DoS; duplicate leaves corrupt the sorted list. Combines with G-12 (cross-site harvest) and G-2 |
| G-2 | **CONFIRMED** + extra bug | `verifier-service/src/routes/revocation.ts:75-96` self-revoke takes any nullifier, no proof. `:6` admin key defaults to `halp-admin-dev-key` (also hard-coded in `public/index.html:804`); `:28` compares with `!==`. `:95` answers `success:true` even when the registry write failed (`registryTxSuccess=false`) | Anyone bans anyone through the verifier too; admin API open by default; silent failed bans |
| G-3 | **CONFIRMED** | `wallet-sdk/src/master-secret-manager.ts:155-162`: KEK = SHA256 of a constant string. The PoC decrypts the keychain blob with it and recovers `ms`. keytar falls back to an in-memory map silently (`:16-26`) | Encryption at rest is cosmetic; anyone with read access to the keychain entry gets `ms` (= every nullifier, unlinkability gone) |
| G-4 | **CONFIRMED**, partly **DIFFERENT FROM THE DOC** | Registry tree, verifier challenges / nonce guard / sessions, wallet-service credentials are in memory. PoC: registry restart → banned `Nf` gone, non-membership witness available again. The issuer service holds **no** BBS+ key yet (`/approve` is 501), so "restart invalidates issued credentials" is a Stage 5 requirement, not current behaviour | Restart lifts every ban; restart reopens the replay window (G-5) |
| G-5 | **CONFIRMED** | Nothing in `proveAuth` / the SNARK depends on the verifier challenge (`auth-orchestrator.ts` `authChallenge`). PoC: a captured package + proof is accepted under a NEW challenge on another instance / after restart; only the wallet-chosen `sessionNonce` guard stops same-instance replay. Challenge sampled mod `r_BLS` (`challenge-manager.ts:118-120`): ~58 % of values ≥ `p_BN254` | Replay / relay of a captured login; G-4 widens it |
| G-6 | **CONFIRMED**, worse than the doc | `AuthPackage.blindingFactorHex` is an ordinary field; `JSON.stringify` includes it. With `r`, `C_bj − r·H_bj = ms·G_bj` is a **static tag**: two logins on two domains give the same point | Full cross-domain linkability if the package is ever sent as-is (the doc only implied a 2^64 dlog) |
| G-7 | **CONFIRMED** (doc); **closed by removal 2026-12-26** | `crossgroup-bounded.ts:74-77` claims 2^-120 for the relaxed-opening prover; the 2026-11-24 audit built a rational-witness forgery accepted with advantage `b^-R = 2^-8` | Not exploitable end-to-end: `Num2Bits(129)` on `masterSecret` (`halp-auth.circom:243`) is the range proof Leg C needs. The docstring misleads anyone who would relax it. *2026-12-26:* Leg C, `crossgroup-bounded.ts` and `Num2Bits(129)` are removed by A1 (`docs/a1-migration.md`); the attack needed two group orders and there is now one field |
| G-8 | **CONFIRMED**, **DIFFERENT FROM THE DOC** | `challenge-manager.ts:228-241` falls back to `SHA256("HALP_EMPTY_TREE_ROOT_V1")`. It is not a Poseidon root and is ≥ `p_BN254`, so no proof can satisfy it, and step 6 (`atomicNullifierAndRootCheck`) already fails closed | Availability / observability, not a bypass: the verifier hides the outage and hands out unusable challenges |
| G-9 | **CONFIRMED** (latent) | `jwt-manager.ts:3` `dev-secret`; PoC token signed offline verifies. No `iss`/`aud`/`jti`; HS path has no algorithm pin (`:16`) | Forged sessions the moment Stage 6 step 7 is wired |
| G-10 | **CONFIRMED** | PoC: `proveHiddenFinish` twice on one state → `(sMs1−sMs2)/(c1−c2) = ms`; `crossgroup proveFinish` twice → `(z1−z2)/(c1_i−c2_i) = ms` over ℤ | Any caller that retries a finish with a new challenge leaks `ms`. Most likely trigger: Stage 6 retry after a challenge expiry |
| R-1 | **ALREADY FIXED** | `halp-auth.circom:326` `Num2Bits_strict()` + recomposition of bits 0..251 (`:331-337`). `LessThan(252)` inputs: `nullifier` (< 2^252 by that recomposition), `lowNullifier` / `lowNullifierNextValue` (`Num2Bits(252)`, `:150/:153`). PoC: the alias witness `low252(H + p)` is **rejected** at witness generation | No aliasing risk. **No circuit change needed.** A regression test pins it |
| R-2 | open (policy) | `ms` is chosen by the holder at issuance (`blind-issuance.ts`), and every nullifier is `Poseidon(ms, domain)` | A banned holder who obtains a second credential has fresh nullifiers everywhere — see §4 |
| R-3 | **CONFIRMED** (document only) | `circuits/scripts/trusted-setup.js` runs one `zKey.contribute`; `snark-verifier.ts:233-237` loads the vk with no hash pinning | Whoever ran the setup can forge proofs — see §5 |

## 2. Solutions, scores and choices

Scores: **Sec** security gain · **Circ** circuit/setup impact · **API** wire/API change ·
**S6** fit with the §10 Stage 6 steps · **Cx** complexity / new deps · **Cost** perf / size.
(++ very good … −− very bad.)

### G-6 — blinding factor on the wire
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| A. `proveAuth` returns `{pkg, secrets}` | ++ | none | −− every caller | + | + | 0 |
| **B. `AuthPackage` loses the field; `r` lives in a module-private `WeakMap` keyed by the package; `toWire()` from an explicit field list; strict `parseAuthPackage()`** | ++ | none | − (field removed) | ++ (HTTP needs a wire codec anyway) | + | 0 |
| C. Delete the field in `toWire()` only | + | none | 0 | + | ++ | 0 |

**Chosen: B.** `snarkLegBInputs(pkg)` keeps working for the object `proveAuth` returned; a copy or a parsed
package cannot produce SNARK inputs (clear error). Test: JSON never contains `r`; `parseAuthPackage`
rejects unknown keys; wire round-trip verifies.

### G-9 — JWT
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| **A. HS256, `JWT_SECRET` required (≥ 32 bytes), `iss`/`aud` = VERIFIER_DOMAIN, 15-min `exp`, random `jti`, `algorithms:['HS256']` pinned** | + | none | 0 | ++ | ++ | 0 |
| B. EdDSA with `kid` (third parties verify with the public key) | ++ | none | − key mgmt | + | − | 0 |

**Chosen: A** now (no new dep, nothing outside the verifier checks tokens yet); B listed for Stage 7.
Dev: random per-process secret + loud warning, never a constant. Unused RS256 path removed.

### Admin key (part of G-2)
**Chosen:** `ADMIN_API_KEY` required, ≥ 32 bytes, compared with `timingSafeEqual` over SHA-256
digests, no default (dev: random per-process key printed once with a warning). UI default value removed.

### G-8 — placeholder root
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| **A. Fail closed: no challenge without a valid root (2 s timeout, 64-hex, < p_BN254) → HTTP 503** | + | none | 503 added | ++ | ++ | 0 |
| B. A + cache a registry-**signed** root with a short max age | + avail. | none | − registry signing key | + | − | 0 |

**Chosen: A.** B is a policy question (Q4).

### G-7 — Leg C docstring
*Closed by removal on 2026-12-26 (A1): Leg C no longer exists, so neither the docstring nor the range check it
relied on does. The text below is the record of the 2026-12-07 fix.*

**Chosen:** correct the docstring (standalone soundness ≈ 2^-8 against a rational-witness prover; system
soundness relies on the circuit's `Num2Bits(129)`; do not relax it), and a circuit regression test:
a witness with `ms = 2^129` fails, `ms = 2^129 − 1` does not fail the range check. Same test file pins
R-1 (alias witness rejected). Alternative considered: add the bound check to Leg C itself (OKMZ range
proof) — larger proof, redundant with the circuit; rejected.

### G-10 — single-use prover state
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| **A. Finish marks the state consumed, zeroes the nonces, and a second finish throws** (bbs-noble, crossgroup-bounded, crossgroup-eq-bits) | ++ | none | 0 | ++ | ++ | 0 |
| B. Stop exporting the split API, only `proveAuth` | ++ | none | −− benches / tests use the split | + | − | 0 |

**Chosen: A** (B breaks `bench-pic.js`, `bench-emit-csv.mjs` and tests that measure the halves).

### G-5 — bind the verifier challenge
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| **A. Verifier context in the FS transcript (`HALP_AUTH_V2`): purpose, challenge, challengeId, registryRoot, domainHash, pinned issuer pk, revealed indices + values; SNARK `challenge` = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p_BN254; challenge rejection-sampled < p_BN254; consumed before any expensive check** | ++ | **none** (`challenge` is already public) | − `AuthProveInput.context` required, `verifyLogin(…, expected)` takes an object | ++ | + | ~0 |
| B. Wallet uses the verifier challenge as `sessionNonce` | + | none | − nonce semantics change | + | + | 0 |
| C. Verifier-signed challenge (G-12 option B) | + | none | −− key distribution | − | −− | 0 |

**Chosen: A.** The verifier recomputes the transcript from **its own** stored challenge record, never from
package fields. `AuthPackage` gains `challengeId` and `purpose` so the verifier can find the record.
Tests: replay under a new challenge, wrong root, wrong issuer key, wrong purpose, missing context all
rejected; sampler stays below p_BN254.

### G-1 — registry writes
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| a. **Canonical nullifier values** (parse to bigint, require < 2^252, key by value; reject duplicates by value) | + | none | 0 (input validation) | ++ | ++ | 0 |
| b1. **Per-domainHash trees + Ed25519-signed write requests** (registry holds `domainHash → verifier pubkey`; request = {domainHash, nullifier, ts, nonce, sig}; ±60 s window; append-only audit log); verifier serves its own domain's root | ++ | none (`registryRoot` already public) | −− every verifier and the registry change | ++ | − (Node built-in Ed25519, no dep) | 0 |
| b2. mTLS between verifier and registry | + | none | − infra | + | −− certs | 0 |
| b3. Shared bearer token | − | none | − | + | ++ | 0 |

**Chosen: a now; b1 pending Q1** (API change every verifier depends on).

### G-2 — self-revoke
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| **A. Fresh login proof with purpose `HALP_SELF_REVOKE` bound in the transcript (G-5); the verifier revokes the `nullifier` from the verified public signals, never a client value** | ++ | none | − route body changes | ++ (same pipeline as `/proof/verify/hybrid`) | + | one login proof |
| B. Valid session JWT | + | none | − | − needs Stage 6 sessions + G-9 | + | 0 |

**Chosen: A**, built as one shared `verifyLoginRequest()` in `auth-checks.ts` (steps 2–6 of §10, with a
required `ISSUER_PUBLIC_KEYS` trust store). Stage 6's `/proof/verify/hybrid` calls the same function,
then issues the JWT. The route answers success only when the registry write succeeded.

### G-3 — master secret at rest
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| **A. Random 32-byte KEK in the OS keychain (separate entry), AES-256-GCM with the holder DID as AAD, v1 blobs migrated on read; fail closed without keytar (dev: in-memory + loud warning); passphrase-protected export/import with scrypt (N=2^17, r=8, p=1, 16-byte salt)** | + | none | 0 (lazy init) | + | + (Node built-in scrypt, no dep) | ~0.3 s per export/import |
| B. Passphrase-derived KEK for everything (Argon2id) | ++ | none | − passphrase prompt on every login | − | − (Argon2 = native dep) | per unlock |
| C. Hardware-backed key (TPM / Secure Enclave) | ++ | none | − | − | −− platform code | 0 |

**Chosen: A.** Argon2id would be preferable to scrypt but needs a dependency (asked as part of Q2 only if you want it).

### G-4 — persistence
| Candidate | Sec | Circ | API | S6 | Cx | Cost |
|---|---|---|---|---|---|---|
| A. Storage interfaces + in-memory + append-only JSONL files (registry leaves + audit, nonces, challenges, sessions); rebuild the tree on boot and compare the stored root | + | none | 0 | ++ | + (no dep) | fsync per write |
| B. Interfaces + `node:sqlite` (built into Node 22, prints an ExperimentalWarning) | + | none | 0 | ++ | + | low |
| C. Interfaces + `better-sqlite3` (native dependency) | + | none | 0 | ++ | − | low |

**Pending Q2.** Recommended: A (no dependency; the registry is append-only by nature).

## 3. Order and dependencies

1. G-6 → 2. G-9 → 3. admin key → 4. G-8 → 5. G-7 (+ R-1 lock) → 6. G-10 → 7. G-5 → 8. G-1a →
9. G-2 (needs G-5's purpose tag and the admin-key work) → 10. G-3.
Blocked on answers: G-1b (Q1), G-4 (Q2), R-2 (Q3), G-8 cache (Q4). G-1b should land before G-4 so the
persistent store is per-domain from the start.

After each item: §9 suite, both regression scripts, `node e2e-halp.mjs`.

## 4. R-2 — a new credential escapes every ban (analysis only)

Root cause: nullifiers are `Poseidon(ms, domain)` and the holder picks `ms` at every issuance.

| Option | How | Privacy cost | Build cost |
|---|---|---|---|
| 1. Issuance policy | Issuer issues at most one live credential per vetted identity; re-issuance only after revoking the old one at the issuer, with a waiting period | none | low (issuer DB). Doesn't stop the ban escape, only rate-limits it |
| 2. Identity-derived `ms` via a **threshold** OPRF | `ms = low128(Poseidon(k·P_id))` with `k` Shamir-shared among `t`-of-`n` independent key holders; issuance proves the committed `ms` is that output (spec: `docs/r2-identity-bound-ms.md`). *Correction 2026-12-08:* a single-issuer OPRF does not work — the issuer knows the identity and could evaluate the PRF itself | `ms` becomes as secret as identity proofing at `t` key holders; `t` colluding holders recover it | high: new issuance circuit + its own ceremony, key-holder services; login circuit unchanged |
| 3. Issuer-assigned hidden enrollment id `uid` | Nullifier = `Poseidon(uid, domain)` | **issuer can compute every nullifier → links all of a user's logins to their identity** | circuit change + new zkey |
| 4. Escrowed revocation handle | Each login carries `Enc(pk_TTP, rh)`; a judge can open a banned session and the issuer revokes the credential | a trusted opener can deanonymize | medium–high |
| 5. Accept | Bans are per credential; rely on issuance cost | none | none |

Recommendation: **1 now** (cheap, documents the limit honestly) and **2 as the research direction**.
3 is the cheapest real fix but destroys the privacy goal; 4 trades it for a trusted opener.

## 5. R-3 — multi-party phase-2 ceremony and vk pinning (procedure; not executed)

1. **Freeze inputs.** Tag the commit; publish `sha256` of `halp-auth.circom`, `halp-auth.r1cs`, the
   circom version, and the phase-1 file (`powersOfTau28_hez_final_16.ptau`, checked against the
   published Hermez hash).
   *Since the BLS12-381 port (2026-12-17, `docs/leg-b-curve-migration.md` §6):* the Hermez file is BN254-only
   and cannot serve this circuit. Phase 1 is HALP's own Powers of Tau, run by the same parties before step 2:
   `snarkjs powersoftau new bls12381 15 pot_0000.ptau`, one `powersoftau contribute` per party (about 15 s
   each at power 15), `powersoftau beacon`, `powersoftau prepare phase2` (about 5 min, once), then
   `powersoftau verify`. Publish that transcript and the final ptau's hash with the inputs above. The r1cs is
   the `--prime bls12381` build.
2. **Initial zkey.** Coordinator: `snarkjs groth16 setup halp-auth.r1cs pot.ptau halp_0000.zkey`; publish its hash.
3. **Contributions (≥ 3 independent parties, at least one outside the project).** Sequentially, each
   party downloads the latest zkey, runs `snarkjs zkey contribute prev.zkey next.zkey --name="<party>"`
   with OS entropy on their own machine, publishes the contribution hash the command prints, and
   destroys the toxic waste (the process memory; ideally an air-gapped, wiped machine).
4. **Beacon.** `snarkjs zkey beacon last.zkey final.zkey <hex of a public randomness value fixed in
   advance, e.g. a drand round or a future block hash> 10`.
5. **Verify.** Anyone: `snarkjs zkey verify halp-auth.r1cs pot.ptau final.zkey` — it prints every
   contribution hash; each party checks theirs is listed.
6. **Export and pin.** `snarkjs zkey export verificationkey final.zkey verification_key.json`;
   `VK_SHA256 = sha256(canonical JSON)`. Pin it in three places: the verifier config (refuse to start
   if the loaded vk's hash differs), the wallet SDK (refuse to prove with a different zkey/vk), and the
   paper/README.
   *Since A1 (2026-12-26) the ceremony must also output δ1.* δ1 is in `final.zkey` only, not in snarkjs's
   verification key, and the website needs it for the D-link. Run `circuits/scripts/export-keys.js` on the
   final zkey: it reads δ1 twice (its own zkey parser and `snarkjs zkey export json`), refuses if they differ
   or if the committed-input key checks fail (γ2 = g2, δ1 valid with `e(δ1, g2) = e(g1, δ2)`, IC_ms ≠ 0), and
   writes `verification_key_with_delta1.json` and its pin **`VK_SHA256_D1`**. Publish δ1 with the transcript,
   and pin `VK_SHA256_D1` (not only `VK_SHA256`) in the verifier config, the wallet and the paper.
7. **Publish** the transcript: all intermediate hashes, names, beacon source, verify output.

Soundness then holds if **one** contributor was honest. The current single-party key stays for
development only. Since 2026-12-17 it is the BLS12-381 key from `circuits/scripts/trusted-setup.js` (phase 1
and phase 2 by one party, power 15), labelled DEV-ONLY in every contribution name and in
`circuits/build/setup-provenance.json`.

**Implementation to add (planned, not done):** `snark-verifier.ts` computes the vk hash at load and
compares it with `VK_SHA256` (required outside `NODE_ENV=development`); `export-keys.js` writes the hash
next to the copies; e2e asserts all copies hash alike.

## 6. Questions for you

- **Q1 (G-1b).** Per-domainHash trees in the registry, with writes signed by each verifier's Ed25519 key
  (registered per domain) and an append-only audit log? This changes `/nullifiers/*` and `/merkle/*`
  for every verifier. **Recommended: yes.**
- **Q2 (G-4).** Which persistent backend: JSONL files (no dependency), `node:sqlite` (built-in,
  experimental warning), or `better-sqlite3` (native dependency)? **Recommended: JSONL files.**
- **Q3 (R-2).** Which policy for re-issuance ban escape? **Recommended: option 1 now, option 2 as research.**
- **Q4 (G-8).** When the registry is down, fail every login (503), or accept a registry-signed root up to N
  seconds old? **Recommended: fail closed (503), no cache.**

**Decisions (2026-12-07): the recommended answers.** Q1 yes (per-domain trees, Ed25519-signed writes,
audit log) · Q2 append-only JSONL files · Q3 option 1 now (one live credential per identity), option 2
(OPRF-derived ms) as research · Q4 fail closed with 503, no cached root.

## 7. Implementation log

**G-6 — done.** `AuthPackage` lost `blindingFactorHex`; `r` lives in a module-private `WeakMap` read
only by `snarkLegBInputs(pkg)` (a copy or a parsed package gets a clear error). New `toWire()`
(explicit field list) and strict `parseAuthPackage()` (exact keys, 64-hex scalars < r, valid points,
ms never revealed, Leg C length). Files: `wallet-sdk/src/auth-orchestrator.ts`,
`test/nonce-reuse-extraction.test.ts`, `wallet-service/src/routes/wallet.ts` (comment). Test:
`test/wire-format.test.ts` (fails on the old code: `JSON.stringify(pkg)` contained `r`).

**G-9 — done.** `verifier-service/src/services/secrets.ts` (`loadSecret`: required, ≥ 32 bytes,
known placeholders refused in every mode, dev → random per process + warning); `jwt-manager.ts`
rewritten: HS256 pinned, `iss` = `aud` = VERIFIER_DOMAIN, random `jti`, 15-min `exp`, `sub` required,
RS256 path removed. `app.ts` loads it at startup (refuses to start). Test: `test/verifier-secrets.test.mjs`
(the Phase 1 `dev-secret` forgery, `alg:none`, other alg/iss/aud, no jti/exp, expired, tampered).

**Admin key — done.** `ADMIN_API_KEY` via `loadSecret` (dev: random, printed once), compared with
`timingSafeEqual` over SHA-256 digests; default removed from `revocation.ts` and the verifier UI;
`scripts/start-all-services.ps1` runs the verifier with `NODE_ENV=development` and no longer sets a
17-byte JWT secret. Test: `test/verifier-secrets.test.mjs` group 3 (old default → 401).

**G-8 — done (fail closed; cache pending Q4).** `ChallengeManager.getRegistryRoot` throws
`RegistryUnavailableError` on unreachable / 2 s timeout / non-200 / non-JSON / root not 64 lowercase
hex < p_BN254; both challenge routes answer **503 + Retry-After: 5**. Placeholder root and its helper
removed. Test: `test/registry-root-failclosed.test.mjs` (8 bad-registry cases, control, both routes).

**G-7 — done (doc + pin).** `crossgroup-bounded.ts` docstring now states the rational-witness attack
(≈ 2^-8 standalone), that system soundness rests on the circuit's `Num2Bits(129)`, and the conditions
for integer equality; condition (3) renamed "challenge space"; `assertParams` message updated
(`test/crossgroup-bounded.test.ts`). Test: `test/circuit-bounds.test.mjs` (ms = 2^129 and ms = ℓ_bj + 5
rejected, 2^129 − 1 accepted). No circuit change.

**R-1 — already fixed; pinned.** `test/circuit-bounds.test.mjs` group 2: a witness claiming
`low252(H + p)` is rejected, the honest nullifier accepted.

**G-10 — done.** `proveHiddenFinish` (bbs-noble), `proveFinish` (crossgroup-bounded and
crossgroup-eq-bits) set `finished`, drop every nonce, and throw on a second call. Split API kept for
the benches. Test: `test/single-use-state.test.ts` (fails on the old code: the second finish succeeded).

**Full check after the quick fixes (G-6, G-9, admin key, G-8, G-7, G-10):** all §9 tests, every
regression script, `node e2e-halp.mjs` and `tsc` in all four services pass. (The suite ran once
after this batch rather than after each item, because the "before" benches were running in the
background and would have been skewed; each item's own regression test ran as it landed.)

**G-5 — done.** `wallet-sdk/src/auth-orchestrator.ts`: `AuthProveInput.context` (the verifier's
`LoginContext` = challengeId, challenge, registryRoot, purpose) and `issuerPk` are **required**;
`validateLoginContext` (64-hex < p_BN254, id `[A-Za-z0-9_.:-]{1,128}`, purpose `login|self-revoke`);
transcript `HALP_AUTH_V2` (length-prefixed: purpose tag, challengeId, challenge, registryRoot, issuer
pk, domainHash, revealed (index, value) pairs, Leg A/C first-round, P, Nf, nonce); SNARK `challenge`
= SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p_BN254 (taken from the prover's private state by
`snarkLegBInputs`, which now also returns `registryRoot`); `AuthPackage` gains `challengeId` and
`purpose`; `verifyAuth(pk, pkg, ctx, …)` and `verifyLogin(pk, pkg, signals, {…ctx, domainHash}, …)`
recompute everything from the verifier's record (new reasons `context`, `purpose`, `registryRoot`).
`verifier-service/src/services/challenge-manager.ts`: `sampleChallenge()` rejection-samples below
p_BN254; `consume(challengeId)` deletes the record before any other check. `auth-checks.ts`: new
`verifyLoginRequest()` (= §10 steps 2–6, consume first, pinned `ISSUER_PUBLIC_KEYS` via
`loadTrustedIssuers`, nullifier taken from the verified public signals) — the function Stage 6 and
self-revoke call. No circuit change; wire/API change for every caller (all updated: e2e, both
benches, all tests). Tests: `test/login-context.test.ts`, `test/challenge-binding.test.mjs` (the
Phase 1 replay now refused on the same and on a restarted instance), 4 new e2e rejection cases
(`replayUnderNewChallengeRejected`, `wrongRegistryRootRejected`, `purposeMismatchRejected`,
`wrongIssuerKeyRejected`). Full suite + e2e (15 rejections) green.

**G-1a — done (canonical keys; G-1b pending Q1).** `registry-service/src/services/indexed-merkle-tree.ts`:
`canonicalNullifier()` (hex with/without 0x, any case, leading zeros optional → 64 lowercase hex;
value must be in (0, 2^252)); `addLeaf`, `hasNullifier`, `getMembershipProof`,
`getNonMembershipProof` key by it; `/nullifiers/register` and `/check` answer 400 for anything else,
`/merkle/proof` 400 via its error path. Test: `test/registry-canonical.test.mjs` (the Phase 1
duplicate now 409; all spellings read as used; sorted list intact after mixed-spelling inserts).
**Still open (G-1b):** writes are unauthenticated and the tree is global — waiting on Q1.

**G-2 — done.** `/admin/self-revoke` now takes `{challengeId, package, proof, publicSignals}` with
purpose `self-revoke` and runs `verifyLoginRequest()` (consume challenge first, pinned
`ISSUER_PUBLIC_KEYS`, own domain, Groth16, registry); it revokes the nullifier from the VERIFIED
public signals; 503 without a trust store or vk; IDS counters fed on failures (the first route that
feeds them). Both revoke routes answer **502 success:false** when the registry write failed (was 200).
Shared `getSharedNonceGuard()`; `SnarkVerifier.getVerificationKey()`. Files:
`verifier-service/src/routes/revocation.ts`, `services/auth-checks.ts`, `services/snark-verifier.ts`.
Test: `test/self-revoke.test.mjs` (Phase 1 request refused, login proof refused, no trust store → 503,
own nullifier revoked, replay refused, registry refusal / outage → 502).

**Extra finding while fixing G-2 — `snark-verifier.ts` never loaded the vk.** `CIRCUITS_DIR` was
`path.join(__dirname, '..', 'circuits')` = `verifier-service/src/circuits` (or `dist/circuits`), which
does not exist, so every proof would have been rejected. Now `'..', '..', 'circuits'`. Covered by
`test/self-revoke.test.mjs` (a real proof verifies through the route). Recorded as **G-13**.

**G-3 — done.** `wallet-sdk/src/master-secret-manager.ts` rewritten: random 32-byte KEK in the
keychain (`kek:v2`), AES-256-GCM with 12-byte IV and AAD = `halp-ms-v2|<did>|<metadata>`; v1 blobs
migrated on read; fail closed without keytar (dev → memory + warning); lazy (importing the SDK never
throws); `exportMasterSecret` / `importMasterSecret` with scrypt (N=2^17, r=8, p=1), DID-bound AAD,
≥ 12-character passphrase, no silent overwrite; injectable `KeyStore` (also the hook for G-4).
No new dependency. Test: `test/master-secret.test.ts` (the Phase 1 constant-key decryption fails;
per-keychain KEK; tamper / DID swap / metadata swap refused; v1 migration; export round trip and its
failure modes; fail-closed branch).

**G-4 — not started: blocked on Q2** (backend choice). G-3's `KeyStore` and the registry's
`canonicalNullifier` keys are the seams the persistent store will use.

**Full check after G-1a, G-2 and G-3:** every §9 test, every regression script, `e2e-halp.mjs`
(15 rejection cases) and `tsc` in all four services pass.


**Q4 — decided: no cache.** G-8 stays fail-closed (503 + Retry-After). Nothing else to build.

**G-1b — done.** `registry-service/src/services/domain-registry.ts`: one `IndexedMerkleTree` per
domainHash (= `PoseidonHash.domainHash` of the canonical domain); writes must carry an Ed25519
signature by the key configured for that domain (`REGISTRY_VERIFIERS` = JSON
`[{domain, publicKey}]`, required outside development): unknown domain 403, bad / other-domain key,
tampered body, stale timestamp (±60 s) or replayed nonce 401, non-canonical or out-of-range nullifier
401/400, already banned 409; writes serialized. Every accepted write is appended (fsync) to a
hash-chained audit log (`ChainedLog`: signed request, key id, root after insert). Routes now take a
`domainHash`: `GET /merkle/root?domainHash=`, `POST /merkle/proof {leaf, domainHash}`,
`POST /nullifiers/check {nullifier, domainHash}`; the unused `/merkle/verify` and the global tree
singleton were removed. Shared code in wallet-sdk: `registry-auth.ts` (`signRegistryWrite`,
`verifyRegistryWrite`, key helpers, `canonicalNullifier` moved here from the registry). Verifier:
`registry-key.ts` (`VERIFIER_REGISTRY_KEY` required, dev → random + the line to paste into the
registry config), `revocation-manager.ts` signs every ban for its own domain, `ChallengeManager` fetches
its own domain's root, `atomicNullifierAndRootCheck` / `verifyLoginRequest` check its own domain's tree,
the admin route refuses another domain or a malformed nullifier (400). `registry-service` now depends on
`wallet-sdk` (local `file:` dependency, no external package). No circuit change: `registryRoot` was
already public. Tests: `test/registry-domains.test.mjs` (replaces `registry-canonical.test.mjs`; the
Phase 1 unsigned write now 401), `test/self-revoke.test.mjs` (signed bans, foreign domain 400). Live
check across real processes: unsigned write 401, signed ban 200, ban visible after a registry restart.

**G-4 — done.** `wallet-sdk/src/storage.ts`: `JsonlLog` (append + fsync, files 0600, corrupt line →
refuse, torn last line cut), `ChainedLog` (SHA-256 chain), `openLog(name)` (`HALP_DATA_DIR`, else
memory only with `NODE_ENV=development`, else refuse). Persisted and replayed at boot:
registry audit log (trees rebuilt, every recorded root re-checked, refuse on mismatch); verifier
`challenges` (issued/consumed events — outstanding challenges survive, consumed never revive),
`nonces`, `sessions`, `revocations` (`verifier-service/src/services/stores.ts`, configured in
`app.ts`); wallet-service `credentials` (`src/credential-store.ts`); issuer `issuance-policy`. All four
services refuse to start without `HALP_DATA_DIR` (and their other required config) outside
development. Not persisted, by design or for Stage 5: the issuer's request queue (Stage 5 replaces its
body with a `BlindCommitMsg`) and the issuer's BBS+ key (not held by the service yet); the master
secret stays in the OS keychain (G-3). Tests: `test/restart-persistence.test.mjs`,
`test/registry-domains.test.mjs` (restart, torn tail, edited / deleted record refused).

**R-2 — option 1 done; option 2 open (research).** `issuer-service/src/services/issuance-policy.ts`:
an identity (the claim field named by `ISSUER_IDENTITY_ATTRIBUTE`, normalised) is stored only as
HMAC-SHA256(`ISSUER_POLICY_SECRET`, …); at most one pending request and one live credential per
identity (409), re-issuance after revocation waits `ISSUER_REISSUE_COOLDOWN_DAYS` (default 30; 429 +
Retry-After); state in the `issuance-policy` log. `/credentials/request` enforces it (400 without the
identity), `/reject` frees the identity; `recordIssued` / `recordRevoked` are the hooks Stage 5's
`/approve` and issuer-side revocation must call. Limit: bans are rate-limited, not permanent — a
revoked holder returns after the cool-down with a fresh ms. Test: `test/issuance-policy.test.mjs`.

**Also:** the secret loader moved to `wallet-sdk/src/secrets.ts` (verifier re-exports it; the issuer
uses it). `scripts/start-all-services.ps1` runs every service with `NODE_ENV=development` and generates
one registry key pair shared by verifier and registry (PowerShell not run here — untested).

**Full check after G-1b, G-4 and R-2:** 14 TypeScript test files, 10 regression scripts,
`e2e-halp.mjs` (15 rejection cases) and `tsc` in all four services pass; registry, issuer and wallet
refuse to start without their configuration (checked live).


**R-3 — VK hash pinning done (2026-12-08; ceremony itself still an operational step).** One
fingerprint `VK_SHA256` = SHA-256 of the verification key's canonical JSON (`wallet-sdk/src/vk-pin.ts`:
`vkHash`, `assertVkPinned`, `zkeyVkHash`, `assertZkeyPinned`). `circuits/scripts/export-keys.js` checks
the zkey and vk belong together and writes `verification_key.sha256` next to every copy (value
`8ae640da…3c3`). Verifier (`snark-verifier.ts`): the key must match `VK_SHA256` from configuration —
missing pin, unreadable key or mismatch → not ready, every proof rejected, `app.ts` refuses to start;
development without a pin trusts the key and prints its hash; `setVerificationKey` refuses unpinned
keys. Prover: `e2e-halp.mjs` calls `assertZkeyPinned` / `assertVkPinned` before proving (Stage 6's SDK
prover must do the same); new e2e rejection case `unpinnedKeysRefused`. Circuit and keys unchanged.
Test: `test/vk-pin.test.mjs` (a swapped key file is refused; before R-3 it was loaded silently).
Not done (by decision): ceremony tooling and a dry run — the procedure stays in §5.

**R-2 option 2 — design spec written (2026-12-08), not implemented.** `docs/r2-identity-bound-ms.md`:
threshold 2HashDH OPRF on Baby JubJub (DKG-shared key across `n` independent key holders, DLEQ-verified
partial evaluations), `ms = low128(Poseidon(k·P_id))`, a new `halp-issue.circom` (~11–14 k constraints)
binding the committed `ms` to the vetted identity plus the existing Leg C link; the login circuit is
unchanged. The decisive trade (§5.1 of the spec): `ms` becomes only as secret as identity proofing at
`t` key holders. Option 1 remains the mitigation in force.

**G-14 and G-15 — found in the full review of 2026-12-23 and fixed the same day** (on the BLS12-381 port,
not on BN254 `main`). Details, tests and the measured cost: `docs/implementation-record.md` §14; rows in
`HALP_SYSTEM_OVERVIEW.md` §8.

- **G-14, registry empty slots.** Unused slots held `Poseidon3(0,0,0)`, the leaf the circuit accepts as
  "end of the list", so a banned holder got a valid non-membership proof through any unused slot. Every
  empty node is now 0 (`indexed-merkle-tree.ts`). No circuit or key change. Test:
  `test/registry-empty-slot.test.mjs`.
- **G-15, proving-key query sections.** The pin and the δ check (R-3, PQ 1b) do not cover them; a key with
  a shifted L entry for `masterSecret` tags `ms` in every proof. `openPinnedProver` (`vk-pin.ts`) now
  verifies every proof under the pinned vk before returning it. Test: `test/zkey-query-tamper.test.mjs`.
