# HALP — End-to-End System Overview

> Updated 2026-12-07 after Stack L (mattr BBS+ + static Baby JubJub commitment) was removed.
> The old two-stack version of this document and all Stack L code are recoverable from the
> git tag `stack-l-final`. File references are relative to the repo root.

---

## 0. State of the system

There is one implementation: the hidden-`ms` cross-group design ("Option 1"; design notes in
[docs/option1_hidden_ms_link_proof.md](docs/option1_hidden_ms_link_proof.md)).

| Part | Status |
|---|---|
| Cryptography — `wallet-sdk/src/{bbs-noble, blind-issuance, babyjub-noble, crossgroup-bounded, auth-orchestrator}.ts` + `circuits/halp-auth.circom` | Complete and tested in-process (`wallet-sdk/test/*`, `wallet-sdk/e2e-halp.mjs`) |
| Evaluation — `wallet-sdk/bench-emit-csv.mjs`, `bench-verifier.mjs`, `gen-paper-tables.mjs`, `eval_figures/` | Measures this stack only |
| HTTP services — registry, challenge, revocation, DID, request queue, credential storage | Running |
| IDS counters, session tracker (pseudonym→nullifier), JWT issuance | Code present but **nothing calls it** until the login route is wired (their only caller was the removed Stack L verifier) |
| HTTP issuance and login | **Not wired yet** — `/credentials/approve`, `/proof/verify/hybrid`, `/api/wallet/request-credential`, `/api/wallet/authenticate` answer **501** (§10) |

| Property | How it is achieved |
|---|---|
| Issuer never sees `ms` | Blind BBS+ issuance: `ms` is message 0, committed with a blinding `s'` |
| Cross-domain unlinkability | No static value is ever shown: Leg A is re-randomised, `C_bj` is freshly blinded per session, `P` is per-session |
| BBS+ ↔ SNARK binding | Leg C cross-group equality proof + one Fiat–Shamir challenge over Legs A and C |
| Revocation | Static per-domain nullifier `Nf`; SNARK non-membership proof against the registry's indexed Merkle tree |

---

## 1. Actors, processes and ports

| Actor | Process / code | Port | Holds (long-term state) |
|---|---|---|---|
| **Issuer** | `issuer-service` (Fastify) | 3001 | Issuer DID, pending/processed requests (in memory). BBS+ key to come with blind issuance |
| **Verifier / Relying party** | `verifier-service` (Fastify) | 3002 | Groth16 verification key, live challenges, session table (pseudonym→nullifier), IDS counters, revocation log, JWT signing key |
| **Registry** | `registry-service` (Fastify) | 3003 | One global **indexed Merkle tree** (height 20, Poseidon) of *revoked* nullifiers |
| **Wallet (holder)** | `wallet-service` (Express) + `wallet-sdk` library | 3004 | Master secret `ms` (keytar / in-memory fallback, AES-GCM), credentials (in-memory `Map`) |
| Circuit | `circuits/halp-auth.circom` → `circuits/build/*` | — | `halp-auth.wasm`, `halp-auth_final.zkey`, `verification_key.json`. `export-keys.js` copies wasm + zkey + vk to `wallet-sdk/circuits/` and **only the vk** to `verifier-service/circuits/` (byte-identical) |

Each service also serves a static UI from `public/`. The registry UI works as-is. The issuer UI works
except its Approve button, which now gets a 501. The wallet and verifier UIs still call some removed
routes. All of them will be updated with Stage 5/6.

---

## 2. Glossary — every value, who creates it, where it goes

| Symbol | What it is | Created by | Leaves the wallet? |
|---|---|---|---|
| `ms` | Master secret, uniform in `[0, 2^128)` (`FieldOperations.MS_BITS = 128`; circuit allows ≤129 bits) | Wallet, once per holder (`MasterSecretManager`) | **Never** |
| `s'` | Blinding of the issuance commitment | Wallet, per issuance (`holderCommit`) | Never; kept until `holderUnblind` |
| `(A, e, s)` | BBS+ signature over `[ms, attr_1 … attr_L]` | Issuer produces `(A, e, s'')`; wallet sets `s = s' + s''` | No; only proofs derived from it leave |
| `r` | Blinding of `C_bj` | Wallet, **fresh every login** (Leg C) | Never (private SNARK input) |
| `C_bj = (Cx, Cy)` | Baby JubJub Pedersen commitment `ms·G_jub + r·H_jub` | Wallet, per login | Yes — SNARK public input and part of Leg C |
| `domainHash` | `Poseidon(domain string chunks)` | Wallet (verifier knows the domain) | Yes, bound into the FS challenge |
| `sessionNonce` | Random field element per login | Wallet today; verifier-bound once G-5 is fixed | Yes — SNARK public input |
| `P` pseudonym | `Poseidon(ms, sessionNonce, domainHash)` — new every login | Wallet | Yes |
| `Nf` nullifier | `Poseidon(ms, domainHash) mod 2^252` — **same every login to the same domain**, different across domains | Wallet | Yes |
| `challenge`, `challengeId` | 32 random bytes reduced mod the **BLS12-381** scalar order, plus an id; single-use, 5-min TTL | Verifier (`ChallengeManager.generateChallenge`) | Sent to wallet, echoed back. **Not used by any proof yet** (G-5) |
| `registryRoot` | Root of the revoked-nullifier tree | Registry; verifier copies it into the challenge | Public |
| Non-membership witness | `lowNullifier, lowNullifierNextValue, lowNullifierNextIdx, siblings[20], pathIndices[20]` | Registry (`POST /merkle/proof`) | Private SNARK input |
| `bbsFingerprint` | Legacy circuit public input, fixed to `0` (`snarkLegBInputs`) | — | Kept only to avoid a new trusted setup |
| Session token | JWT, 1 h default, HS256 with `JWT_SECRET` (defaults to `dev-secret`, G-9). Payload to be defined in Stage 6 (Stack L used `{pseudonym, domain, revealedAttributes}`) | Verifier (`jwt-manager`) — not called yet | Given to wallet |

**Circuit statement** (`circuits/halp-auth.circom`, `HalpAuth(20, 129)`), 8 public inputs in this order
(also `PUBLIC_SIGNAL_ORDER` in `verifier-service/src/services/auth-checks.ts`):
`[pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, bbsFingerprint, sessionNonce]`. It proves:

1. `pseudonym == Poseidon(ms, sessionNonce, domainHash)`
2. `nullifier == low252bits(Poseidon(ms, domainHash))`
3. `C == ms·G_jub + r·H_jub` with `ms < 2^129` (`Num2Bits(129)` — this range check is also what keeps Leg C sound, §6.4)
4. `nullifier` is **not** in the indexed tree with root `registryRoot` (`low < Nf < next` + Merkle path)
5. `challenge`, `bbsFingerprint`, `sessionNonce` are bound into the proof (dummy square constraints)

What `challenge` holds today: `e2e-halp.mjs` sets it to `SHA256(Leg C transcript) mod p_BN254`, which ties
the SNARK to this session's Leg C. `snarkLegBInputs` does not provide it, so the caller must. The
verifier's own challenge is not used yet (G-5).

---

## 3. One-time setup

| Step | Who | What is generated | Where it ends up |
|---|---|---|---|
| Compile circuit + Groth16 setup | Developer: `circuits/build-circuit.sh`, or `cd circuits && npm run build` (compile, then `trusted-setup.js`, then `export-keys.js`; `npm run setup:skip-ptau` reuses an existing ptau) | `.r1cs`, `.wasm`, `_final.zkey`, `verification_key.json` (Hermez ptau 2^16) | `circuits/build/`; `export-keys.js` copies them to `wallet-sdk/circuits/` (all three) and `verifier-service/circuits/` (vk only) |
| Baby JubJub generators | fixed constants | `G_jub` = BASE8, `H_jub` | `babyjub-noble.ts` and the circuit's `BASE_H` (must match) |
| Issuer DID | issuer `did-manager` + `key-manager` | `did:local:…` + key | in memory |
| Issuer BBS+ keys | `BlindIssuance.issuerKeyGen()` | BLS12-381 `sk`, `pk ∈ G2` | to be held by the issuer service (Stage 5); verifiers must **pin** `pk` |
| Registry tree | `registry-service` boot (`IndexedMerkleTree.initialize`) | empty tree | in memory |
| Holder master secret | wallet, first use | `ms` | keytar, AES-256-GCM, key derived from a **constant string** (G-3) |

---

## 4. Issuance — blind BBS+

Code: `wallet-sdk/src/blind-issuance.ts` over `wallet-sdk/src/bbs-noble.ts`. Exercised by
`wallet-sdk/test/blind-issuance.test.ts` and `wallet-sdk/e2e-halp.mjs`.
Over HTTP: the issuer's request queue (`/credentials/request`, `/pending`, `/reject`, `/request-status/:id`)
runs; `/credentials/approve` answers 501 until blind signing is wired in (§10).

```mermaid
sequenceDiagram
  participant W as Wallet (holder)
  participant I as Issuer
  Note over W: ms ∈ [0, 2^128) (already exists)
  W->>W: holderCommit(ms): s' ←$ Fr, C = h0^{s'} · h1^{ms}, PoK{(s', ms)} = (T, z0, z1)
  W->>I: BlindCommitMsg {C, pok:{T,z0,z1}}  + VC attributes (plaintext, the issuer must vet them)
  I->>I: issuerBlindSign(sk, msg, VC):<br/>verify PoK (throw if bad)<br/>attrs = credentialAttributesToScalars(VC) (messages[1..L])<br/>e, s'' ←$ Fr; A = (g1 · h0^{s''} · C · Π h_{i+1}^{attr_i})^{1/(sk+e)}
  I-->>W: PartialSigMsg {A, e, sPP = s''}  + pkHex
  W->>W: holderUnblind: s = s' + s'', verify pairing over [ms, ...attrs] → store (A, e, s)
```

| Hop | Payload | Issuer learns `ms`? |
|---|---|---|
| wallet → issuer | `C` (G1, compressed hex), PoK `(T, z0, z1)`, VC attributes | No — `ms` is hidden by `s'` |
| issuer → wallet | `(A, e, s'')`, issuer `pk ∈ G2` | — |

Message layout (must stay identical at signer, prover and verifier): **scalar 0 = `ms`**, scalars 1.. =
`messageToScalar(credentialToMessages(VC)[i])` from `bbs-proof-utils.ts`.

There is **no Baby JubJub commitment at issuance** — it only appears at login, freshly blinded.

---

## 5. Authentication — three legs, one challenge

Code: `wallet-sdk/src/auth-orchestrator.ts` (Legs A + C, shared challenge) + the circuit (Leg B).
End-to-end harness: `wallet-sdk/e2e-halp.mjs`. Over HTTP: `POST /auth/challenge` runs;
`/proof/verify/hybrid` and the wallet's `/authenticate` answer 501 until Stage 6.

### 5.1 The three legs

| Leg | Curve | Code | Proves | Size |
|---|---|---|---|---|
| **A** — credential | BLS12-381 | `bbs-noble.proveHiddenCommit / proveHiddenFinish / verifyHidden` | "I hold an issuer signature `(A,e,s)` over `[ms, attrs…]`"; reveals chosen attributes, **never index 0 (`ms`)**; exposes the response `sMs = ρ_ms + c·ms` | 656 B |
| **B** — identity & revocation | BN254 (Groth16) | `circuits/halp-auth.circom` via `snarkjs` | §2 circuit statement, against a **fresh** `C_bj` | ~1.3 KB |
| **C** — cross-group link | BLS12-381 G1 + Baby JubJub | `crossgroup-bounded.ts` (`PARAMS_DEFAULT = {t:128, λc:16, λs:88, R:8}`) | The `ms` in Leg A equals the `ms` committed in `C_bj`, via an un-reduced integer response `z = k + c_i·ms`, range-checked | 1,552 B |

### 5.2 Flow

```mermaid
sequenceDiagram
  participant W as Wallet
  participant V as Verifier
  participant R as Registry
  W->>V: POST /auth/challenge {domain}
  V->>R: GET /merkle/root
  V-->>W: challengeId, challenge, registryRoot
  W->>R: POST /merkle/proof — non-membership witness for Nf  [e2e currently uses an empty tree]
  Note over W: sessionNonce ←$ ; P = Poseidon(ms,nonce,domainHash) ; Nf = Poseidon(ms,domainHash) mod 2^252
  Note over W: proveAuth():<br/>1. Leg A round-1: Aprime, Abar, d, C1, C2 (ρ_ms = ms-nonce inside C2)<br/>2. Leg C round-1: fresh ρ, τ → C_bj, P_bls ; T_link = ρ_ms·G + ρ_t·H (only reuse of ρ_ms)<br/>   rep i = 1..8: fresh k_ms,i ←$ [0,2^232), k_ρ,i, k_τ,i → T_bls,i, T_bj,i<br/>3. c = SHA256("HALP_AUTH_V1" ‖ LegA commits ‖ LegC bytes ‖ P ‖ Nf ‖ domainHash ‖ nonce) mod ℓ<br/>   c_i = SHA256("HALP_CG_V2" ‖ c ‖ params ‖ i) mod 2^16<br/>4. under c: Leg A responses (sMs = ρ_ms + c·ms mod r) ; link① reuses sMs, z_t = ρ_t + c·τ<br/>   under c_i: z_ms,i = k_ms,i + c_i·ms over ℤ, z_ρ,i, z_τ,i
  Note over W: snarkLegBInputs(pkg) → Groth16 prove with commitmentX/Y = C_bj, blindingFactor = r,<br/>bbsFingerprint = 0, challenge = SHA256(LegC transcript) mod p_BN254 (caller-computed)
  W->>V: AuthPackage {legA, legC, commitmentX/Y, pseudonym, nullifier, domainHash, sessionNonce, revealedScalars} + Groth16 proof + publicSignals  (no r)
  Note over V: 1. IDS checks · 2. consume challenge + domain match · 3. nonce single-use<br/>4. verifyAuth(PINNED issuer pk, pkg, C_bj): recompute c, verifyHidden → sMs, verify Leg C<br/>5. groth16.verify(vk, publicSignals) · 6. registry: Nf not revoked, root current<br/>7. JWT + session record
  V->>R: POST /nullifiers/check {nullifier}
  R-->>V: {used, currentRoot}
```

**Nonce sharing (audited 2026-12-07).** A nonce is shared only between equations that answer the
**same** challenge:

| Shared nonce | Equations | Challenge | Shared response |
|---|---|---|---|
| `ρ_ms` | Leg A relation R2 (`C2`) and Leg C link ① (`T_link`, on `P_bls`) | `c` | `sMs` (mod r) |
| `k_ms,i` | BLS half (`T_bls,i`) and Baby JubJub half (`T_bj,i`) of repetition `i` | `c_i` | `z_ms,i` (an integer, not reduced) |

Every other nonce is used exactly once: `eT, r2T, r3T, sT`, one `mT[i]` per hidden attribute, `ρ_t`, and
the per-repetition `k_ρ,i, k_τ,i`. Each `k_ms,i` is drawn fresh, uniform on `[0, 2^(t+λc+λs))`, and is
independent of `ρ_ms` and of the other repetitions. So no public difference such as `sMs − z_ms,i` or
`z_ms,i − z_ms,j` reveals `ms`. No abort path exists: `z_ms,i < 2^232 + 2^144 < 2^233` = the verifier
bound for every parameter set `assertParams` accepts. The regression test is
`wallet-sdk/test/nonce-reuse-extraction.test.ts`. It runs 50 logins and tries every cross-challenge
relation, and it must recover nothing. Its positive controls inject the reuse and must recover `ms`.

Code already exists for verifier steps 1–3 and 6–7: `proof-verification.ts`, `challenge-manager.ts`,
`auth-checks.ts`, `jwt-manager.ts`, `session-tracker.ts`. Only the step-1 IDS *block* checks run today.
Steps 2–3 and 6–7 are not called yet, and steps 4–5 still have to be written (Stage 6). The route also
has to call `ids.recordFailedProof` / `recordReplayAttempt` / `recordRequest`, or the IDS never fires.

`blindingFactorHex` (`r`) is a field of the in-memory `AuthPackage` so the wallet can feed the SNARK;
it **must be stripped** before the package is sent (G-6).

### 5.3 What is transferred at login

| Item | Public? | Linkable across logins? |
|---|---|---|
| Leg A proof (randomized `A'`, `Ā`, `d`, commitments, responses), revealed attribute scalars | yes | No (re-randomized each time); revealed attributes are as linkable as their values |
| Leg C proof incl. `C_bj`, `P_bls` | yes | No (fresh `r`, `τ` each login) |
| Groth16 proof + 8 public signals | yes | `P` no; `Nf` **yes, within one domain only** (by design, for banning) |

### 5.4 Security notes from the Leg C audit (2026-11-24)

* Leg C on its own is **not** sound at the claimed level: a prover can make `verifyCrossGroup`
  accept for different integers with probability ≈ 2^-8. The **whole system** remains sound
  because the circuit's `Num2Bits(129)` on `masterSecret` is the range proof the bounded
  technique needs. Do not relax that constraint (G-7).
* `H_jub` comes from circomlib's test vectors, not a reproducible hash-to-curve.

---

## 6. Revocation / banning

```
Admin (x-admin-key) ─► POST /admin/revoke {pseudonym | nullifier, domain, reason}
                         │  pseudonym → nullifier via sessionTracker (in-memory, TTL)
IDS auto-ban ────────────┤  (rate limit per pseudonym; failed-proof / replay streak per IP)
User self-ban ───────────┤  POST /admin/self-revoke {nullifier, domain}   (no proof required! G-2)
                         ▼
              revocation-manager.revoke() ─► registry POST /nullifiers/register {nullifier, domain, pseudonym}
                                                   └─► IndexedMerkleTree.addLeaf(Nf) → new root
Next login: the wallet can no longer produce a non-membership proof for Nf → SNARK fails,
and /nullifiers/check returns used=true.
```

Normal successful logins **do not** add anything to the tree (the nullifier is static per domain).
(The comment on the registry's `/nullifiers/register` route still says it is called after successful
authentication. That comment is stale.)

**Today only the admin revoke by `nullifier` and the self-revoke actually work.** Revoke by `pseudonym`
needs the session tracker, and IDS auto-ban needs the counters. Both are filled only by the login
route, which is not wired yet (§5.2).

---

## 7. Module map

| Concern | Module | Notes |
|---|---|---|
| BBS+ (Leg A, blind signing) | `wallet-sdk/src/bbs-noble.ts` | hand-rolled on `@noble/curves` |
| Issuance protocol | `wallet-sdk/src/blind-issuance.ts` | |
| Leg C | `wallet-sdk/src/crossgroup-bounded.ts` | `crossgroup-eq-bits.ts` is the paper's baseline only (`LEGC=bits`) |
| Legs A + C orchestration | `wallet-sdk/src/auth-orchestrator.ts` | |
| Baby JubJub | `wallet-sdk/src/babyjub-noble.ts` | |
| VC → BBS+ messages | `wallet-sdk/src/bbs-proof-utils.ts` (`credentialToMessages`) | |
| Poseidon / nullifier | `wallet-sdk/src/poseidon-hash.ts`, `nullifier-manager.ts` | applies the `mod 2^252` mask |
| Master secret | `wallet-sdk/src/master-secret-manager.ts` | |
| Groth16 verify (Leg B) | `verifier-service/src/services/snark-verifier.ts` | fails closed without a vk |
| Login checks | `verifier-service/src/services/auth-checks.ts` | nonce replay guard, atomic root+nullifier check, public-signal order |
| Challenges | `verifier-service/src/services/challenge-manager.ts` | |
| Revocation tree | `registry-service/src/services/indexed-merkle-tree.ts` | |

**Remaining duplication (deliberate, low risk):**

| Item | Copies | Note |
|---|---|---|
| Poseidon | `wallet-sdk/src/poseidon-hash.ts`; inline circomlibjs in `registry-service` tree, `e2e-halp.mjs`, benches | all circomlibjs, so they match the circuit; consolidate when wiring Stage 6 |
| Circuit artifacts | `circuits/build/`, `wallet-sdk/circuits/`, `verifier-service/circuits/` (vk only) | byte-identical. The e2e test and the benches read wasm and zkey from `circuits/build/`. `bench-verifier` and `bench-emit-csv` read the vk from `verifier-service/circuits/`, and `e2e-halp` reads it from `circuits/build/` |
| Challenge endpoint | `POST /auth/challenge` and legacy `GET /auth/challenge` | drop GET when the wallet is wired |

---

## 8. Open defects

| # | Where | Problem |
|---|---|---|
| G-1 | `registry-service/src/routes/nullifier-check.ts` | `POST /nullifiers/register` is unauthenticated: anyone who has seen a nullifier (it is public in every login) can ban that user |
| G-2 | `verifier-service/src/routes/revocation.ts` | `/admin/self-revoke` needs no proof of knowledge of `ms`; admin key defaults to `halp-admin-dev-key` |
| G-3 | `wallet-sdk/src/master-secret-manager.ts` | `ms` encryption key is derived from a constant string — encryption at rest provides no protection |
| G-4 | all services | All state (issuer keys, credentials, challenges, tree, sessions) is in memory; a restart invalidates issued credentials |
| G-5 | `auth-orchestrator.ts` / `e2e-halp.mjs` | The verifier's challenge is **not** bound: `sessionNonce` is wallet-chosen, and the shared FS challenge doesn't include a verifier nonce. When wiring, hash the verifier's `challenge` into the FS transcript and use it for the SNARK `challenge` input. Caution: the verifier samples it mod the BLS12-381 order (≈2^254.9), which is larger than the BN254 field (≈2^253.6), so roughly 58% of challenges would wrap. Either sample it below p_BN254 or pass a hash of it reduced mod p_BN254 |
| G-6 | `auth-orchestrator.ts` | `AuthPackage.blindingFactorHex` must not be serialized to the verifier |
| G-7 | `crossgroup-bounded.ts` docstring | Claims 2^-120 standalone soundness; actual is 2^-8 (system soundness relies on the circuit's `Num2Bits(129)`) |
| G-8 | `verifier-service/src/services/challenge-manager.ts` | If the registry is down, uses a hard-coded placeholder root instead of failing |
| G-9 | `verifier-service/src/services/jwt-manager.ts` | `JWT_SECRET` defaults to `dev-secret`, so anyone can forge session tokens unless the variable is set |
| G-10 | `bbs-noble.ts` / `crossgroup-bounded.ts` (exported commit/finish split) | The prover's commit state can be reused: calling `proveHiddenFinish` / `proveFinish` twice on one state with two different `c` leaks `ms`. `proveAuth` never does this. Stage 6 must not cache round-1 state across verifier challenges. Make the state single-use, for example by zeroing the nonces after finish |

The Stack L defects (L-1 … L-7: broken anonymous requester, claims encrypted under a public key,
lost blinding factor, fake "demo" proofs, static `C` revealed, issuer key taken from the proof,
replayable `/auth/verify`) were removed together with their code.

---

## 9. Running and checking

```bash
cd wallet-sdk && npm install && npm run build
npx tsc -p tsconfig.test.json && for t in _tbuild/test/*.test.js; do node $t; done; rm -rf _tbuild
node e2e-halp.mjs                 # complete Legs A+B+C + mix-and-match rejections → bench-results.json
node bench-pic.js                 # Leg C operating points → bench-pic.json (needed by the next two)
node bench-verifier.mjs           # verifier-side cost → bench-verifier-results.json
node bench-emit-csv.mjs           # eval_figures/data/*.csv (N_PIC_BITS=0 skips the slow bits baseline)
node gen-paper-tables.mjs         # paper/halp-eval-tables.tex (reads bench-results, bench-pic, bench-verifier-results)
cd ../eval_figures && python3 halp_eval_figures.py
```

Services: `npm install && npm run dev` in each of `registry-service`, `verifier-service`,
`issuer-service`, `wallet-service` (or `scripts/start-all-services.ps1`).

---

## 10. Remaining work (Stage 5/6)

```
ISSUANCE (once per credential)
  wallet:  ms (128-bit, keytar)  ──holderCommit──►  {C = h0^s'·h1^ms, PoK}
  issuer:  verify PoK, vet attributes, blindSign  ──►  {A, e, s''}, pk
  wallet:  unblind → (A, e, s) over [ms, attrs], verify, store {VC, sig, pk}

LOGIN (every session, per domain)
  verifier ──► {challengeId, challenge, registryRoot}
  registry ──► non-membership witness for Nf
  wallet:   nonce, P, Nf ; proveAuth (Leg A + Leg C, one FS challenge that includes the verifier challenge)
            Groth16 (Leg B) on fresh C_bj, challenge = verifier challenge
  wallet ──► {legA, legC, groth16 proof, publicSignals, revealedScalars}    (no r)
  verifier: consume challenge, nonce fresh, verifyAuth with the PINNED issuer pk,
            groth16.verify, C_bj match, registry check (Nf not revoked, root current) → JWT

REVOCATION
  admin / IDS / proven self-ban ──► authenticated registry insert of Nf
```

1. Issuer `/credentials/request` + `/approve`: accept `BlindCommitMsg`, return `PartialSigMsg`; wallet keeps `s'` until approval, then unblinds.
2. Move the Groth16 glue out of `e2e-halp.mjs` into an SDK module; wire it into `wallet-service /authenticate`.
3. Implement `/proof/verify/hybrid` (steps listed in `proof-verification.ts`), with a pinned issuer key and the verifier challenge bound (G-5).
4. Feed the registry's real tree into the wallet's non-membership witness; update the wallet and verifier UIs.
5. Fix G-1 … G-10.
