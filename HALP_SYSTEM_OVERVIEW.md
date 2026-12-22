# HALP — End-to-End System Overview

> Updated 2026-12-07 after Stack L (mattr BBS+ + static Baby JubJub commitment) was removed, and again
> after the defect remediation in [docs/defect-remediation-plan.md](docs/defect-remediation-plan.md).
> Updated 2026-12-17: Leg B moved off BN254. The circuit is compiled for BLS12-381, Poseidon runs over its
> scalar field q, and `C_bj` lives on Jubjub ([docs/leg-b-curve-migration.md](docs/leg-b-curve-migration.md)).
> Measured costs, tests and open items of the port: [docs/implementation-record.md](docs/implementation-record.md) §13.
> Updated 2026-12-23: G-14 (empty registry slots) and G-15 (proving-key query sections) fixed (§8; record §14).
> Rows that describe history (fixed defects) keep the BN254 names they had then.
> The old two-stack version of this document and all Stack L code are recoverable from the
> git tag `stack-l-final`. File references are relative to the repo root.

---

## 0. State of the system

There is one implementation: the hidden-`ms` cross-group design ("Option 1"; design notes in
[docs/option1_hidden_ms_link_proof.md](docs/option1_hidden_ms_link_proof.md)).

| Part | Status |
|---|---|
| Cryptography — `wallet-sdk/src/{bbs-noble, blind-issuance, jubjub-noble, crossgroup-bounded, auth-orchestrator}.ts` + `circuits/halp-auth.circom` | Complete and tested in-process (`wallet-sdk/test/*`, `wallet-sdk/e2e-halp.mjs`). Leg B on BLS12-381 since 2026-12-17, with a **dev-only** key (§3) |
| Evaluation — `wallet-sdk/bench-emit-csv.mjs`, `bench-verifier.mjs`, `gen-paper-tables.mjs`, `eval_figures/` | Measures this stack only |
| HTTP services — registry, challenge, revocation, DID, request queue, credential storage | Running |
| Verifier pipeline `verifyLoginRequest()` (§10 steps 2–6) | Implemented and tested; used by `/admin/self-revoke` (G-2). `/proof/verify/hybrid` will call it in Stage 6 |
| Session tracker (pseudonym→nullifier), JWT issuance | Hardened (G-9) but **not called yet** — the login route (Stage 6) issues them. IDS counters are fed by the self-revoke route only |
| Required configuration (all services refuse to start without it unless `NODE_ENV=development`, which uses random values / memory with loud warnings) | **all:** `HALP_DATA_DIR` (G-4). **verifier:** `VERIFIER_DOMAIN`, `JWT_SECRET` and `ADMIN_API_KEY` (≥ 32 bytes), `VERIFIER_REGISTRY_KEY` (Ed25519 seed, G-1b), `VK_SHA256` (pinned verification-key fingerprint, R-3); `ISSUER_PUBLIC_KEYS` for any proof verification (503 otherwise). **registry:** `REGISTRY_VERIFIERS` (domain → Ed25519 public key). **issuer:** `ISSUER_POLICY_SECRET`, `ISSUER_IDENTITY_ATTRIBUTE` (R-2) |
| Persistence (G-4) | Append-only JSONL logs in `HALP_DATA_DIR` (fsync per record, files 0600), replayed at boot: registry audit log (hash-chained), verifier challenges / nonces / sessions / revocations, wallet credentials, issuer issuance policy |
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
| **Issuer** | `issuer-service` (Fastify) | 3001 | Issuer DID, pending requests (in memory until Stage 5 reworks `/request`), issuance policy (one live credential per identity, HMAC-keyed, persisted, R-2). BBS+ key to come with blind issuance |
| **Verifier / Relying party** | `verifier-service` (Fastify) | 3002 | **`VERIFIER_DOMAIN`** (G-12), **`ISSUER_PUBLIC_KEYS`** (pinned, G-5), Groth16 verification key, live challenges, used session nonces, session table (pseudonym→nullifier), IDS counters, revocation log, `JWT_SECRET` (G-9), `ADMIN_API_KEY` (G-2) , `VERIFIER_REGISTRY_KEY` (G-1b) — state persisted in `HALP_DATA_DIR` (G-4) |
| **Registry** | `registry-service` (Fastify) | 3003 | **One indexed Merkle tree per domainHash** (height 20, Poseidon) of *revoked* nullifiers; the Ed25519 public key of each domain's verifier (`REGISTRY_VERIFIERS`); a hash-chained audit log of every ban, replayed at boot (G-1b, G-4) |
| **Wallet (holder)** | `wallet-service` (Express) + `wallet-sdk` library | 3004 | Master secret `ms` (OS keychain, AES-256-GCM under a random keychain KEK, G-3; in-memory only with `NODE_ENV=development`), credentials (persisted, G-4) |
| Circuit | `circuits/halp-auth.circom` → `circuits/build/*` | — | `halp-auth.wasm`, `halp-auth_final.zkey`, `verification_key.json`. `export-keys.js` copies wasm + zkey + vk to `wallet-sdk/circuits/` and **only the vk** to `verifier-service/circuits/` (byte-identical), with `setup-provenance.json` next to each copy |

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
| `r` | Blinding of `C_bj` | Wallet, **fresh every login** (Leg C) | Never: not an `AuthPackage` field; kept in the prover's private state and read only by `snarkLegBInputs` (G-6) |
| `C_bj = (Cx, Cy)` | Jubjub Pedersen commitment `ms·G_J + r·H_J` | Wallet, per login | Yes — SNARK public input and part of Leg C |
| `domainHash` | `PoseidonHash.domainHash(domain)` = one Poseidon over the 31-byte chunks of **`canonicalizeDomain(domain)`** (exact host: lowercase, IDNA→punycode, one trailing dot and the port dropped; `wallet-sdk/src/domain.ts`) | Wallet, from the **verifier's origin** (`loginDomain(verifierUrl, challenge)`: https host, refuses a challenge naming another domain). The verifier computes it from its configured **`VERIFIER_DOMAIN`**, never from a request (G-12) | Yes — **public SNARK input 6** and in the FS transcript. `verifyLogin` rejects a mismatch in either (G-11) |
| `sessionNonce` | Random field element per login | Wallet | Yes — SNARK public input; single-use per verifier (defense in depth; the bound challenge is the replay protection, G-5) |
| `P` pseudonym | `Poseidon(ms, sessionNonce, domainHash)` — new every login | Wallet | Yes |
| `Nf` nullifier | `Poseidon(ms, domainHash) mod 2^252` — **same every login to the same domain**, different across domains | Wallet | Yes |
| `challenge`, `challengeId` | Uniform **below q**, the BLS12-381 scalar field (rejection sampling, `sampleChallenge`), plus an id; single-use (`consume` deletes it before any check), 5-min TTL | Verifier (`ChallengeManager.generateChallenge`); no challenge without a valid registry root (503, G-8) | Wallet proves under it: it is in the `HALP_AUTH_V2` transcript and in the SNARK binding value (G-5). The package carries only `challengeId` |
| `registryRoot` | Root of **this domain's** revoked-nullifier tree (64 hex < q) | Registry (`GET /merkle/root?domainHash=`); verifier copies it into the challenge (G-1b) | Public; bound in the transcript and equal to the SNARK's public `registryRoot` (G-5) |
| `purpose` | `login` or `self-revoke` | Wallet, per proof | In the transcript; a proof for one purpose is refused for the other (G-5, G-2) |
| Non-membership witness | `lowNullifier, lowNullifierNextValue, lowNullifierNextIdx, siblings[20], pathIndices[20]` | Registry (`POST /merkle/proof`) | Private SNARK input |
| Session token | JWT, HS256 pinned, `iss` = `aud` = VERIFIER_DOMAIN, random `jti`, 15-min `exp`, `sub` = pseudonym; `JWT_SECRET` required, ≥ 32 bytes (G-9) | Verifier (`jwt-manager`) — Stage 6 step 7 | Given to wallet |

**Circuit statement** (`circuits/halp-auth.circom`, `HalpAuth(20, 129)`), 8 public inputs in this order
(also `PUBLIC_SIGNAL_ORDER` in `verifier-service/src/services/auth-checks.ts`):
`[pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, domainHash, sessionNonce]`. Since G-11,
`domainHash` takes the old `bbsFingerprint` slot. It is compiled with `--prime bls12381` against the vendored
circomlib fork `circuits/vendor/circomlib-bls12381/`; the constraint count is 19,837 (19,879 on BN254 until
2026-12-17). It proves:

1. `pseudonym == Poseidon(ms, sessionNonce, domainHash)`
2. `nullifier == low252bits(Poseidon(ms, domainHash))`
3. `C == ms·G_J + r·H_J` on Jubjub, with `ms < 2^129` (`Num2Bits(129)` — this range check is also what keeps Leg C sound, §5.4) and `r < 2^252` (`Num2Bits(252)`)
4. `nullifier` is **not** in the indexed tree with root `registryRoot` (`low < Nf < next` + Merkle path)
5. `challenge`, `domainHash`, `sessionNonce` are bound into the proof (dummy square constraints)

The circuit cannot know which domain is right; it only proves that P and Nf were derived from the
**public** `domainHash`. The verifier must compare that value with its own domain. `verifyLogin` does
this (§5.2).

What `challenge` holds (G-5): `SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q`, where
`transcript` is the `HALP_AUTH_V2` Fiat–Shamir transcript (purpose, challengeId, the verifier's
challenge, registryRoot, issuer pk, domainHash, revealed attributes, Legs A/C first round, P, Nf,
nonce). So Leg B is bound to the verifier's single-use challenge and to this session's Legs A and C.
`snarkLegBInputs` returns it (and the challenge's `registryRoot`); `verifyLogin` recomputes it from the
verifier's own challenge record. No circuit change was needed: `challenge` was already public.

Range checks the system depends on, pinned by `test/circuit-bounds.test.mjs`: `Num2Bits(129)` on
`masterSecret` (G-7) and `Num2Bits_strict` for the 252-bit nullifier (R-1). On BLS12-381 `Num2Bits_strict` is
the fork's 255-bit version (R-1 row, §8); `test/groth16-bls12381.test.mjs` also checks the nullifier bounds
with real proofs under the dev key.

---

## 3. One-time setup

| Step | Who | What is generated | Where it ends up |
|---|---|---|---|
| Compile circuit + Groth16 setup | Developer: `circuits/build-circuit.sh`, or `cd circuits && npm run build` (compile, then `trusted-setup.js`, then `export-keys.js`; `npm run setup:skip-ptau` reuses an existing ptau) | `.r1cs`, `.wasm`, `_final.zkey`, `verification_key.json`, `setup-provenance.json` (BLS12-381; dev-only ptau 2^15 made by `trusted-setup.js` itself, since the Hermez ptau is BN254-only) | `circuits/build/`; `export-keys.js` copies them to `wallet-sdk/circuits/` (all three) and `verifier-service/circuits/` (vk only). **The current zkey (2026-12-17, BLS12-381) comes from a single-party dev setup, phase 1 and phase 2** (`setup-provenance.json`: `devOnly: true`): whoever ran it could forge proofs. A deployment needs a multi-party phase 1 and phase 2 |
| Pin the verification key (R-3) | `export-keys.js`, after `verifyBuild` passes: the zkey and vk belong together, δ1/δ2 are well-formed (PQ plan 1b), and `snarkjs.zKey.verifyFromR1cs` accepts the zkey for this r1cs and ptau. If any check fails, nothing is copied | `VK_SHA256` = SHA-256 of the vk's canonical JSON, written to `verification_key.sha256` next to every copy; current value `68512d2fbc7f3a1d3328b45508ae4fb25ec55c9fd92ae9d105d9f1754c0a718c` (the BLS12-381 dev key of 2026-12-17; the BN254 key was `8ae640daebede663b4e082a10e59bd1b01c417bae4f5d92d96a488520f5ff3c3`) | publish it; set `VK_SHA256` on every verifier (it refuses to start otherwise) and give it to provers, who prove only through `openPinnedProver`: the pin (`assertZkeyPinned`), `assertZkeyWellFormed`, and a self-check of every proof under the pinned vk (G-15), so their privacy does not depend on who ran the setup. A new setup = a new pin |
| Jubjub generators | Zcash GroupHash of "G" and "H" (personalization `HALP_PC_`), recomputed at load | `G_J`, `H_J` | `jubjub-noble.ts` and the circuit's `BASE_G` / `BASE_H` (must match; `test/jubjub-noble.test.ts`, `test/circuit-bounds.test.mjs`) |
| Issuer DID | issuer `did-manager` + `key-manager` | `did:local:…` + key | in memory |
| Issuer BBS+ keys | `BlindIssuance.issuerKeyGen()` | BLS12-381 `sk`, `pk ∈ G2` | to be held by the issuer service (Stage 5); verifiers must **pin** `pk` |
| Registry trees | `registry-service` boot (`DomainRegistry.open`) | one tree per domain, rebuilt by replaying the audit log; every recorded root re-checked (refuse to start on mismatch) | `HALP_DATA_DIR/registry-audit.jsonl` |
| Verifier ↔ registry key | `generateRegistryKeyPair()` (wallet-sdk) | Ed25519 seed + public key | seed → verifier `VERIFIER_REGISTRY_KEY`; public key → registry `REGISTRY_VERIFIERS` for the verifier's domain |
| Holder master secret | wallet, first use | `ms` | OS keychain: AES-256-GCM under a random 32-byte KEK stored in the keychain, AAD = DID + metadata; v1 (constant-key) blobs re-wrapped on read; passphrase export with scrypt (G-3). Metadata = `{msBits, createdAt, version}`. Since PQ plan 1c (2026-12-09), no G1 "base pseudonym" is derived or stored. Old blobs that hold one still load; the field is ignored and dropped on re-wrap, import and export |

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

There is **no Jubjub commitment at issuance** — it only appears at login, freshly blinded.

---

## 5. Authentication — three legs, one challenge

Code: `wallet-sdk/src/auth-orchestrator.ts` (Legs A + C, shared challenge) + the circuit (Leg B).
End-to-end harness: `wallet-sdk/e2e-halp.mjs`. Over HTTP: `POST /auth/challenge` runs;
`/proof/verify/hybrid` and the wallet's `/authenticate` answer 501 until Stage 6.

### 5.1 The three legs

| Leg | Curve | Code | Proves | Size |
|---|---|---|---|---|
| **A** — credential | BLS12-381 | `bbs-noble.proveHiddenCommit / proveHiddenFinish / verifyHidden` | "I hold an issuer signature `(A,e,s)` over `[ms, attrs…]`"; reveals chosen attributes, **never index 0 (`ms`)**; exposes the response `sMs = ρ_ms + c·ms` | 656 B |
| **B** — identity & revocation | BLS12-381 (Groth16) | `circuits/halp-auth.circom` via `snarkjs` | §2 circuit statement, against a **fresh** `C_bj` | 1,695 B (proof + publicSignals JSON; 1,384 B on BN254), `scratch/bench-bls12381-2026-12-17/bench-results.json` |
| **C** — cross-group link | BLS12-381 G1 + Jubjub | `crossgroup-bounded.ts` (`PARAMS_DEFAULT = {t:128, λc:16, λs:106, R:8}`, PQ plan 1a; λs = 105 on Baby JubJub) | The `ms` in Leg A equals the `ms` committed in `C_bj`, via an un-reduced integer response `z = k + c_i·ms`, range-checked. Only together with Leg B (§5.4) | 1,568 B |

### 5.2 Flow

```mermaid
sequenceDiagram
  participant W as Wallet
  participant V as Verifier
  participant R as Registry
  Note over W: domain = loginDomain(verifierUrl) = canonical https host the wallet connected to (G-12)
  W->>V: POST /auth/challenge {}   (a domain, if sent, must canonicalize to VERIFIER_DOMAIN, else 400)
  V->>R: GET /merkle/root?domainHash=Poseidon(VERIFIER_DOMAIN)
  V-->>W: challengeId, challenge (< q), domain = VERIFIER_DOMAIN, registryRoot   (503 if the registry is down, G-8)
  Note over W: loginDomain(verifierUrl, challenge): challenge.domain ≠ own domain → DomainMismatchError, no proof<br/>domainHash = PoseidonHash.domainHash(domain)
  W->>R: POST /merkle/proof {leaf: Nf, domainHash} — non-membership witness in THIS domain's tree  [e2e uses the empty tree; since G-14 its all-zero-sibling root is the registry's real empty root]
  Note over W: sessionNonce ←$ ; P = Poseidon(ms,nonce,domainHash) ; Nf = Poseidon(ms,domainHash) mod 2^252
  Note over W: proveAuth({context: {challengeId, challenge, registryRoot, purpose}, issuerPk, …}):<br/>1. Leg A round-1: Aprime, Abar, d, C1, C2 (ρ_ms = ms-nonce inside C2)<br/>2. Leg C round-1: fresh ρ, τ → C_bj, P_bls ; T_link = ρ_ms·G + ρ_t·H (only reuse of ρ_ms)<br/>   rep i = 1..8: fresh k_ms,i ←$ [0,2^250), k_ρ,i, k_τ,i → T_bls,i, T_bj,i<br/>3. c = SHA256(HALP_AUTH_V2 transcript: purpose ‖ challengeId ‖ challenge ‖ registryRoot ‖ issuer pk ‖ domainHash ‖ revealed ‖ LegA commits ‖ LegC bytes ‖ P ‖ Nf ‖ nonce) mod ℓ_J<br/>   c_i = SHA256("HALP_CG_V2" ‖ c ‖ params ‖ i) mod 2^16<br/>4. under c: Leg A responses (sMs = ρ_ms + c·ms mod r) ; link① reuses sMs, z_t = ρ_t + c·τ<br/>   under c_i: z_ms,i = k_ms,i + c_i·ms over ℤ, z_ρ,i, z_τ,i
  Note over W: commit/finish states are single-use (G-10)<br/>snarkLegBInputs(pkg) → Groth16 prove with commitmentX/Y = C_bj, blindingFactor = r (private state, G-6),<br/>domainHash (PUBLIC), registryRoot = challenge's root, challenge = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q
  W->>V: {challengeId, package: toWire(pkg) — challengeId, purpose, legA, legC, C_bj, P, Nf, domainHash, nonce, revealed (no r) — Groth16 proof, publicSignals}
  Note over V: verifyLoginRequest():<br/>2. consume(challengeId) FIRST (single use) · record.domain == VERIFIER_DOMAIN<br/>3. parseAuthPackage (strict) · package answers this challengeId and purpose · nonce single-use<br/>4. verifyLogin(each PINNED ISSUER_PUBLIC_KEYS, pkg, publicSignals, {own challenge record, Poseidon(VERIFIER_DOMAIN)}):<br/>   transcript + public domainHash == own · P, Nf, nonce, C_bj, registryRoot, SNARK challenge == recomputed<br/>   then verifyAuth: recompute c from the OWN record, verifyHidden → sMs, verify Leg C<br/>5. groth16.verify(vk, publicSignals) · 6. registry: Nf (from the verified signals) not revoked, root current<br/>7. (Stage 6) JWT + session record
  V->>R: POST /nullifiers/check {nullifier, domainHash}
  R-->>V: {used, currentRoot} of this domain's tree
```

**Nonce sharing (audited 2026-12-07).** A nonce is shared only between equations that answer the
**same** challenge:

| Shared nonce | Equations | Challenge | Shared response |
|---|---|---|---|
| `ρ_ms` | Leg A relation R2 (`C2`) and Leg C link ① (`T_link`, on `P_bls`) | `c` | `sMs` (mod r) |
| `k_ms,i` | BLS half (`T_bls,i`) and Jubjub half (`T_bj,i`) of repetition `i` | `c_i` | `z_ms,i` (an integer, not reduced) |

Every other nonce is used exactly once: `eT, r2T, r3T, sT`, one `mT[i]` per hidden attribute, `ρ_t`, and
the per-repetition `k_ρ,i, k_τ,i`. Each `k_ms,i` is drawn fresh, uniform on `[0, 2^(t+λc+λs))`, and is
independent of `ρ_ms` and of the other repetitions. So no public difference such as `sMs − z_ms,i` or
`z_ms,i − z_ms,j` reveals `ms`. No abort path exists: `z_ms,i < 2^250 + 2^144 < 2^251` = the verifier
bound (`2^zBits`, zBits = t+λc+λs+1) at the default parameters (it was `2^249 + 2^144 < 2^250` at λs = 105),
and the same holds for every parameter set `assertParams` accepts. The regression test is
`wallet-sdk/test/nonce-reuse-extraction.test.ts`. It runs 50 logins and tries every cross-challenge
relation, and it must recover nothing. Its positive controls inject the reuse and must recover `ms`.

Steps 2–6 are implemented as `verifyLoginRequest()` in `verifier-service/src/services/auth-checks.ts`
and exercised end to end by `/admin/self-revoke` and `test/challenge-binding.test.mjs`. What Stage 6
adds for login: call it with purpose `login` from `/proof/verify/hybrid` (the IDS block checks already
run there), feed `ids.recordFailedProof` / `recordReplayAttempt` on failure as self-revoke does, then
step 7 (`sessionTracker.recordSession` + `jwtManager.sign`).

The C_bj blinding `r` is not part of `AuthPackage` (G-6): `JSON.stringify(pkg)` and `toWire(pkg)` never
contain it; a parsed or copied package cannot produce SNARK inputs.

### 5.3 What is transferred at login

| Item | Public? | Linkable across logins? |
|---|---|---|
| Leg A proof (randomized `A'`, `Ā`, `d`, commitments, responses), revealed attribute scalars | yes | No (re-randomized each time); revealed attributes are as linkable as their values |
| Leg C proof incl. `C_bj`, `P_bls` | yes | No (fresh `r`, `τ` each login) |
| Groth16 proof + 8 public signals | yes | `P` no; `Nf` **yes, within one domain only** (by design, for banning) |
| `challengeId`, `purpose` | yes | No (fresh per challenge) |

### 5.4 Security notes from the Leg C audit (2026-11-24)

* Leg C on its own is **not** sound at the claimed level: a prover can make `verifyCrossGroup`
  accept for different integers with probability ≈ 2^-8. The **whole system** remains sound
  because the circuit's `Num2Bits(129)` on `masterSecret` is the range proof the bounded
  technique needs. Do not relax that constraint (G-7; the docstring now says so, and
  `test/circuit-bounds.test.mjs` pins it).
* PQ plan 1a (2026-12-09) makes this structural. `verifyAuth` refuses to run Leg C without the
  SNARK's public commitment (`Cbj-snark-missing`), so Leg C is never accepted alone. Binding is
  now argued from the circuit's opening `ms_bj < 2^129`:
  - The condition is `2^zBits + 2^(129+λc) < ℓ_bj`.
  - It replaces the old extraction condition `t+2λc+λs+1 ≤ 249`.
  - That lets `λs` rise from 88 to 105 (`maxLambdaS = 249 − t − λc`), at a cost of 16 B.
  - Since the BLS12-381 port (2026-12-17) the bound is ℓ_J ≈ 2^251.86 instead of ℓ_bj ≈ 2^250.60:
    `maxLambdaS = 250 − t − λc`, so λs = 106 (114 and 121 for the balanced and conservative sets), at the
    same sizes.

  `test/legc-rational-witness.test.mjs` shows two things at the old and the new parameters:
  - the forgery itself is accepted by `verifyCrossGroup` alone;
  - the circuit rejects its only known opening of `C_bj`, failing `Num2Bits`.
* Privacy of Leg B does not depend on who ran the Groth16 setup, provided the proving key is
  well-formed **and** the proof verifies under the pinned vk. Provers get both from `openPinnedProver`:
  - once, `assertZkeyWellFormed` (PQ plan 1b): δ1 ∈ G1 and δ2 ∈ G2 are valid, non-identity points
    with e(δ1, g2) = e(g1, δ2). The `VK_SHA256` pin cannot catch a bad δ1, because δ1 is not in the vk;
  - for every proof, `groth16.verify` under the pinned vk; a proof that fails is never returned (G-15).
    The pin and the δ check do not cover the proving key's query sections: a key with the pinned vk and
    a shifted L entry for `masterSecret` makes every proof carry e(E, δ2)^ms, a static per-holder tag.
    A proof that verifies has C fixed by A, B and the public inputs, so it carries nothing.
* *Resolved by the port (2026-12-17):* `G_J` and `H_J` are Zcash GroupHash outputs (personalization
  `HALP_PC_`), recomputed at load and pinned by `test/jubjub-noble.test.ts`. On BN254, `H_jub` came from
  circomlib's test vectors, not a reproducible hash-to-curve.

---

## 6. Revocation / banning

```
Admin (x-admin-key, ≥ 32 bytes, constant-time) ─► POST /admin/revoke {pseudonym | nullifier, domain, reason}
                         │  pseudonym → nullifier via sessionTracker (in-memory, TTL)
IDS auto-ban ────────────┤  (rate limit per pseudonym; failed-proof / replay streak per IP)
User self-ban ───────────┤  POST /admin/self-revoke {challengeId, package, proof, publicSignals}
                         │  purpose "self-revoke", full verifyLoginRequest(); revokes the Nf of the
                         │  VERIFIED proof (G-2)
                         ▼
              revocation-manager.revoke() ─► registry POST /nullifiers/register
                   {domainHash, nullifier, ts, nonce, reason, signature}   Ed25519 by VERIFIER_REGISTRY_KEY (G-1b)
                                                   └─► key for that domain? fresh ts? unused nonce? → 403/401
                                                   └─► canonicalNullifier → that domain's tree.addLeaf(Nf) → new root
                                                   └─► audit log append (hash chain, fsync) (G-4)
              success only if the registry write happened (else 502, G-2)
Next login: the wallet can no longer produce a non-membership proof for Nf (not even through an unused slot, G-14) → SNARK fails,
and /nullifiers/check returns used=true.
```

Normal successful logins **do not** add anything to the tree (the nullifier is static per domain).

The registry keys nullifiers by **value** (64 lowercase hex, in (0, 2^252)); other spellings or
values are 400 (G-1a). Writes are no longer anonymous and global (G-1b): the registry accepts a ban
only when it is signed by the key it holds for that domain's verifier, puts it in that domain's tree
only, and logs it in the hash-chained audit log, which is replayed at every start (G-4).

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
| Jubjub | `wallet-sdk/src/jubjub-noble.ts` (replaced `babyjub-noble.ts` on 2026-12-17) | |
| VC → BBS+ messages | `wallet-sdk/src/bbs-proof-utils.ts` (`credentialToMessages`) | |
| Poseidon / nullifier / domain | `wallet-sdk/src/poseidon-hash.ts`, `nullifier-manager.ts` | applies the `mod 2^252` mask; `domainHash(domain)` is the one domain hash (not `hashString`, which leaves domains of 31 bytes or less unhashed) |
| Master secret | `wallet-sdk/src/master-secret-manager.ts` | keychain KEK, AAD, v1 migration, scrypt export/import, injectable `KeyStore` (G-3) |
| Wire format | `wallet-sdk/src/auth-orchestrator.ts` (`toWire`, `parseAuthPackage`) | explicit field list; strict parser (G-6) |
| Groth16 verify (Leg B) | `verifier-service/src/services/snark-verifier.ts` | fails closed without a vk; vk path fixed (G-13) |
| Circuit library | `circuits/vendor/circomlib-bls12381/` | circomlib 2.0.5 fork for BLS12-381: Poseidon over q, 255-bit `Num2Bits_strict` / `AliasCheck`, `CompConstant` over q, Jubjub `BabyAdd` / `BabyCheck`; `circomlib-2.0.5.diff` is the whole change |
| Setup, export, key checks | `circuits/scripts/trusted-setup.js`, `circuits/scripts/export-keys.js`, `wallet-sdk/src/vk-pin.ts` | dev-only setup labelled DEV-ONLY with `setup-provenance.json`; `verifyBuild` before any copy; `assertZkeyPinned`, `assertZkeyWellFormed`; `openPinnedProver`, the only prover a wallet may use (G-15). Keys that are not BLS12-381 are refused |
| Login checks | `wallet-sdk/src/auth-orchestrator.ts` (`verifyLogin`, `validateLoginContext`, `snarkChallenge`, `fiatShamirChallenge`, `PUBLIC_SIGNAL_ORDER`); `verifier-service/src/services/auth-checks.ts` | auth-checks: **`verifyLoginRequest`** (steps 2–6), `loadTrustedIssuers`, `expectedDomainHash()`, shared nonce guard, atomic root+nullifier check |
| Verifier config / secrets | `verifier-service/src/services/{verifier-domain,secrets}.ts` | `VERIFIER_DOMAIN`, `JWT_SECRET`, `ADMIN_API_KEY` (required, dev fallbacks random) |
| Session tokens | `verifier-service/src/services/jwt-manager.ts` | HS256 pinned, iss/aud, jti, 15-min exp (G-9) |
| Challenges | `verifier-service/src/services/challenge-manager.ts` | `sampleChallenge` (< q), `consume`, fail-closed root fetch (G-5, G-8) |
| Revocation registry | `registry-service/src/services/domain-registry.ts` over `indexed-merkle-tree.ts` | per-domain trees, signed writes, audit log, boot replay (G-1b, G-4) |
| Registry write auth | `wallet-sdk/src/registry-auth.ts`; verifier `services/registry-key.ts` | Ed25519 sign / verify, `canonicalNullifier` (shared) |
| Persistence | `wallet-sdk/src/storage.ts`; verifier `services/stores.ts`; wallet-service `src/credential-store.ts` | `JsonlLog`, `ChainedLog`, `openLog(HALP_DATA_DIR)` |
| Issuance policy | `issuer-service/src/services/issuance-policy.ts` | one live credential per HMAC'd identity, cool-down (R-2) |

**Remaining duplication (deliberate, low risk):**

| Item | Copies | Note |
|---|---|---|
| Poseidon | `wallet-sdk/src/poseidon-hash.ts` (@noble/curves Poseidon over q; constants from `circuits/scripts/gen-poseidon-constants.mjs`, also written to the vendored circomlib fork) | One implementation: the `registry-service` tree, `e2e-halp.mjs` and the benches call `PoseidonHash`, so they match the circuit (KATs: `test/poseidon-bls12381.test.mjs`). Until 2026-12-17 all of them used circomlibjs's BN254 Poseidon. The registry's empty-tree hashes changed with it, so a registry starts fresh |
| Circuit artifacts | `circuits/build/`, `wallet-sdk/circuits/`, `verifier-service/circuits/` (vk only) | byte-identical. The e2e test and the benches read wasm and zkey from `circuits/build/`. `bench-verifier` and `bench-emit-csv` read the vk from `verifier-service/circuits/`, and `e2e-halp` reads it from `circuits/build/` |
| Challenge endpoint | `POST /auth/challenge` and legacy `GET /auth/challenge` | drop GET when the wallet is wired |

---

## 8. Defects

Remediation plan, scores and implementation log: [docs/defect-remediation-plan.md](docs/defect-remediation-plan.md).
Phase 1 reproductions (against commit `1d08511`): `wallet-sdk/test/investigation/phase1-defects.mjs`
(historical: it loads `babyjub-noble`, removed by the port, so it runs only at that commit).

| # | Where | Problem / status |
|---|---|---|
| ~~G-1~~ **fixed 2026-12-07** | `registry-service` | Anyone who saw a nullifier could ban that user (unauthenticated register, one global tree); spellings of one value became separate leaves. **Fix:** G-1a keys by value (`canonicalNullifier`, (0, 2^252)); G-1b one tree per domainHash, writes Ed25519-signed by the key configured for that domain (403 / 401 otherwise, ±60 s, nonce once), hash-chained audit log; the verifier signs with `VERIFIER_REGISTRY_KEY` and reads only its own domain's root. No circuit change. Tests: `test/registry-domains.test.mjs`, `test/self-revoke.test.mjs`; live cross-process check |
| ~~G-2~~ **fixed 2026-12-07** | `verifier-service/src/routes/revocation.ts` | Self-revoke banned **any** nullifier with no proof; the admin key defaulted to `halp-admin-dev-key` and was compared with `!==`; both routes answered success when the registry write failed. **Fix:** self-revoke takes a fresh proof with purpose `self-revoke` and runs `verifyLoginRequest()` (pinned `ISSUER_PUBLIC_KEYS`, challenge consumed first), revoking the nullifier from the verified signals; `ADMIN_API_KEY` required ≥ 32 bytes, constant-time compare, no default; 502 when the registry write fails. Tests: `test/self-revoke.test.mjs`, `test/verifier-secrets.test.mjs` |
| ~~G-3~~ **fixed 2026-12-07** | `wallet-sdk/src/master-secret-manager.ts` | The KEK was SHA256 of a constant string (PoC decrypted the keychain blob); keytar fell back to memory silently. **Fix:** random 32-byte KEK in the keychain, AES-256-GCM with DID+metadata AAD, v1 blobs migrated, fail closed without keytar (dev: memory + warning), scrypt passphrase export/import. No new dependency. Test: `test/master-secret.test.ts` |
| ~~G-4~~ **fixed 2026-12-07** | all services | A registry restart lifted every ban (PoC); verifier, wallet state vanished. **Fix:** append-only JSONL logs in `HALP_DATA_DIR` (fsync, 0600, corrupt → refuse, torn tail cut, audit log hash-chained), replayed at boot: registry (roots re-checked), verifier challenges / nonces / sessions / revocations, wallet credentials, issuer policy; every service refuses to start without `HALP_DATA_DIR` outside development. Not persisted: the issuer request queue and BBS+ key (Stage 5). Tests: `test/restart-persistence.test.mjs`, `test/registry-domains.test.mjs` |
| ~~G-5~~ **fixed 2026-12-07** | `auth-orchestrator.ts`, `challenge-manager.ts`, `auth-checks.ts` | A captured login replayed under a new challenge on another instance / after a restart (PoC); the challenge was sampled mod r_BLS. **Fix:** required `LoginContext` (challengeId, challenge, registryRoot, purpose) + issuer pk in the `HALP_AUTH_V2` transcript; SNARK `challenge` = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p; challenges rejection-sampled < p_BN254 and consumed before any check; `verifyLoginRequest()`. No circuit change. Tests: `test/login-context.test.ts`, `test/challenge-binding.test.mjs`, 4 e2e rejection cases. *Since 2026-12-17:* mod q and < q (BLS12-381) |
| ~~G-6~~ **fixed 2026-12-07** | `auth-orchestrator.ts` | `AuthPackage.blindingFactorHex` was serialized; with `r`, `C_bj − r·H = ms·G_bj` linked every login across domains (PoC). **Fix:** field removed, `r` in module-private prover state; `toWire()` / strict `parseAuthPackage()`. Test: `test/wire-format.test.ts` |
| ~~G-7~~ **fixed 2026-12-07** (doc) | `crossgroup-bounded.ts` docstring | Claimed 2^-120; the rational-witness attack succeeds with ≈ 2^-8. **Fix:** docstring states the attack and that system soundness rests on the circuit's `Num2Bits(129)`. Test: `test/circuit-bounds.test.mjs` (ms = 2^129 and ℓ_bj + 5 rejected). **PQ plan 1a (2026-12-09):** `verifyAuth` now fails closed without the SNARK commitment, and λs = 105 is justified by the circuit-bound condition (§5.4). Test: `test/legc-rational-witness.test.mjs`. *Since 2026-12-17:* Jubjub, λs = 106, aliases shifted by ℓ_J |
| ~~G-8~~ **fixed 2026-12-07** | `challenge-manager.ts`, `auth-challenge.ts` | Registry down → a SHA256 placeholder root (not a Poseidon root, ≥ p) was issued; availability, not a bypass. **Fix:** no valid root (2 s timeout, 64 hex < p) → `RegistryUnavailableError` → **503 + Retry-After**. A cached signed root is a policy option (plan Q4). Test: `test/registry-root-failclosed.test.mjs`. *Since 2026-12-17:* 64 hex < q |
| ~~G-9~~ **fixed 2026-12-07** | `jwt-manager.ts`, `secrets.ts` | `JWT_SECRET` defaulted to `dev-secret` (PoC forged a token). **Fix:** required ≥ 32 bytes (placeholders refused; dev → random per process), HS256 pinned, `iss`/`aud` = VERIFIER_DOMAIN, `jti`, 15-min `exp`. Test: `test/verifier-secrets.test.mjs` |
| ~~G-10~~ **fixed 2026-12-07** | `bbs-noble.ts`, `crossgroup-bounded.ts`, `crossgroup-eq-bits.ts` | Finishing one commit state twice leaked `ms` (PoC, both legs). **Fix:** finish marks the state finished, drops the nonces, and a second finish throws. Test: `test/single-use-state.test.ts` |
| ~~G-11~~ **fixed 2026-12-07** | `circuits/halp-auth.circom`, verifier | `domainHash` was a **private** circuit input, and no verifier compared it with its own domain. A banned holder picked `d_fake`, got a nullifier not in the tree, and logged in: a PoC with the real registry tree and the verifier's vk accepted 3/3 forged logins. Each `d_fake` was also a fresh Sybil identity on the same domain. **Fix:** `domainHash` is public input 6 (in place of `bbsFingerprint`); `verifyLogin` rejects if the transcript or public `domainHash` ≠ `PoseidonHash.domainHash(own domain)`, and checks that P, Nf, nonce, C_bj and the SNARK challenge equal the package. Regression tests: `test/domainhash-forgery.test.mjs`, `test/domain-binding.test.ts`, and 4 new e2e rejection cases. Needs a new zkey (single-party dev setup, §3) Only meaningful together with G-12: the verifier's expected domain must be its own configured one |
| ~~G-12~~ **fixed in code 2026-12-07; HTTP wiring pending (Stage 6)** | wallet UI/SDK, `auth-challenge.ts`, `challenge-manager.ts`, Stage 6 step list | The login domain was a free string chosen by the client: the wallet UI had a domain text box independent of the verifier URL, POST `/auth/challenge` copied `domain` from the body, legacy GET used `'default'` for everyone, and the Stage 6 steps took the expected domain from the stored (client) challenge. Nothing was canonicalized. A PoC with the real ChallengeManager and registry showed: (S1) `evil.example` naming `bank.example` harvested the user's bank nullifier (cross-site link); (S2) with G-1 it banned the user at the bank; (S3) a banned user got fresh nullifiers at the real bank with `BANK.example` / `bank.example.` / `bank.example:443`, reopening G-11. **Fix (option A):** one `canonicalizeDomain` (`wallet-sdk/src/domain.ts`) used by the wallet, the verifier and `PoseidonHash.domainHash`; the wallet takes the domain from the verifier's https origin (`domainFromOrigin` / `loginDomain`, http only for loopback) and refuses a mismatching challenge; the verifier requires `VERIFIER_DOMAIN` (refuses to start without it unless `NODE_ENV=development`, then warns), issues challenges only for it, rejects other client domains with 400, and `expectedDomainHash()` takes no argument. Regression: `test/domain-origin.test.mjs`, `test/domain.test.ts`. **Still open until Stage 6:** wallet-service `/authenticate` must call `loginDomain`; `/proof/verify/hybrid` must run the steps (both 501). No verifier-signed challenge (option B): cross-device flows where the wallet cannot see the TLS origin are not supported |
| ~~G-13~~ **fixed 2026-12-07** | `verifier-service/src/services/snark-verifier.ts` | Found while fixing G-2: the vk path pointed at `src/circuits` / `dist/circuits`, which do not exist, so the verifier never loaded its key (every proof would have been rejected). Now `verifier-service/circuits/`. Covered by `test/self-revoke.test.mjs` |
| ~~G-14~~ **fixed 2026-12-23** | `registry-service/src/services/indexed-merkle-tree.ts` | Found in the 2026-12-23 review. Every unused tree slot held `Poseidon3(0,0,0)`, the hash of the leaf (low = 0, next = 0, idx = 0) that the circuit accepts as "end of the list" for any nullifier. A banned holder pointed the non-membership proof at an unused slot and got a **valid** Groth16 proof against the current root (PoC with the real registry tree and dev key). Only the verifier's registry lookup (step 6) stopped the login, so the SNARK did not enforce revocation. **Fix:** every empty node, leaf or subtree, is the field element 0; opening an empty slot needs a Poseidon3 preimage of 0. No circuit or key change. Side effect: the empty-tree root is now the all-zero-sibling root that `e2e-halp.mjs` and the circuit tests use. A registry audit log from before the fix cannot be replayed (refuse to start, as after the port). Test: `test/registry-empty-slot.test.mjs` (with a positive control: the same forgery verifies under the old encoding) |
| ~~G-15~~ **fixed 2026-12-23** | `wallet-sdk/src/vk-pin.ts`, `e2e-halp.mjs` | Found in the 2026-12-23 review. The prover's checks (`assertZkeyPinned`, `assertZkeyWellFormed`) cover the vk and δ, not the proving key's query sections. A key with the pinned vk whose L entry for `masterSecret` is shifted by a point E passes both; its proofs fail verification but carry e(E, δ2)^ms, computable from public data, so whoever supplies the zkey links every login across domains (PoC: same tag for one holder at two domains). `docs/pq-claim.md` condition 3 wrongly said δ ≠ 0 was enough. **Fix:** `openPinnedProver(zkey, pin)` runs both key checks once and verifies every proof under the pinned vk, never returning one that fails (≈ 11 ms per proof); e2e proves through it and adds the rejection case `taggingZkeyRefused`. Test: `test/zkey-query-tamper.test.mjs`. Still open: the Stage 6 wallet prover must use it |
| ~~R-1~~ **already fixed; pinned 2026-12-07** | `circuits/halp-auth.circom:329` | Review asked for a strict decomposition of the 252-bit nullifier: it already uses `Num2Bits_strict` (AliasCheck); `LessThan(252)` inputs are all < 2^252. A witness claiming `low252(H + p)` is rejected. No circuit change. Test: `test/circuit-bounds.test.mjs`. *2026-12-17:* on BLS12-381 it is the 255-bit `Num2Bits_strict` of the vendored circomlib fork (the stock 254-bit one rejects ≈ 55% of honest users there: every hash ≥ 2^254, ≈ 45%, and through its AliasCheck constant also those in (q − 1 − 2^254, 2^254), ≈ 10%), and the rejected alias is `low252(H + q)` |
| R-2 | issuance | **Mitigated (option 1, 2026-12-07); permanent fix specified, not built (2026-12-08).** A new credential means a fresh `ms` and fresh nullifiers. In force: one pending request and one live credential per vetted identity (HMAC-keyed), cool-down after revocation (409 / 429) — bans are rate-limited, not permanent. Test: `test/issuance-policy.test.mjs`. Permanent fix: identity-bound `ms` from a **threshold** OPRF (a single-issuer OPRF does not work: the issuer knows the identity), a new issuance circuit and key-holder services — spec `docs/r2-identity-bound-ms.md`; its central trade (`ms` only as secret as identity proofing at `t` key holders) needs your decision before building |
| R-3 | `snark-verifier.ts`, `export-keys.js`, `wallet-sdk/src/vk-pin.ts` | **Pinning fixed 2026-12-08; ceremony still to run.** The verifier loaded any vk on disk and the prover any zkey. Now `VK_SHA256` (canonical-JSON SHA-256) is required: the verifier refuses to start or verify on a missing or mismatched pin, `setVerificationKey` refuses unpinned keys, provers call `assertZkeyPinned` (e2e does; new rejection case `unpinnedKeysRefused`). Test: `test/vk-pin.test.mjs`. **Still open:** the zkey itself comes from a single-party phase 2 — run the multi-party ceremony (plan §5) with independent contributors, then publish and pin its new `VK_SHA256`. **PQ plan 1b (2026-12-09):** provers also call `assertZkeyWellFormed`, and `export-keys.js` verifies the build first (`verifyFromR1cs` included) and copies nothing on failure. New e2e case: `malformedZkeyRefused`. Tests: `test/vk-pin.test.mjs`, `test/export-keys-verify.test.mjs`. *2026-12-17:* the BLS12-381 key comes from a dev-only single-party phase 1 **and** phase 2 (`setup-provenance.json`, `devOnly: true`), so the ceremony now includes HALP's own phase 1; `export-keys.js` and `vk-pin.ts` refuse keys that are not BLS12-381. Test: `test/groth16-bls12381.test.mjs` |

The Stack L defects (L-1 … L-7: broken anonymous requester, claims encrypted under a public key,
lost blinding factor, fake "demo" proofs, static `C` revealed, issuer key taken from the proof,
replayable `/auth/verify`) were removed together with their code.

---

## 9. Running and checking

```bash
cd wallet-sdk && npm install && npm run build
npx tsc -p tsconfig.test.json && for t in _tbuild/test/*.test.js; do node $t; done; rm -rf _tbuild
for t in test/*.test.mjs; do node $t; done   # regression scripts (real circuit / services in-process):
#   challenge-binding (G-5) · circuit-bounds (G-7, R-1) · domainhash-forgery (G-11) · domain-origin (G-12)
#   registry-domains (G-1, G-4) · registry-root-failclosed (G-8) · self-revoke (G-2, G-13) · verifier-secrets (G-9, admin key)
#   restart-persistence (G-4) · issuance-policy (R-2) · vk-pin (R-3, PQ 1b) · export-keys-verify (PQ 1b)
#   legc-rational-witness (G-7, PQ 1a) · registry-empty-slot (G-14) · zkey-query-tamper (G-15)
#   groth16-bls12381 · circomlib-bls12381 · poseidon-bls12381 (BLS12-381 port; jubjub-noble runs in the loop above)
node e2e-halp.mjs                 # complete Legs A+B+C + 18 rejection cases → bench-results.json (refuses unpinned or malformed keys)
node bench-pic.js                 # Leg C operating points → bench-pic.json (needed by the next two)
node bench-verifier.mjs           # verifier-side cost → bench-verifier-results.json
node bench-emit-csv.mjs           # eval_figures/data/*.csv (N_PIC_BITS=0 skips the slow bits baseline)
node gen-paper-tables.mjs         # paper/halp-eval-tables.tex (reads bench-results.json, bench-pic.json, eval_figures/data/*.csv)
cd ../eval_figures && python3 halp_eval_figures.py
```

Every bench script and the figure script take `BENCH_OUT_DIR=<dir>` to write into a scratch directory
instead of the committed locations (`gen-paper-tables` and the figures then read from it too).

Services: `npm install && npm run dev` in each of `registry-service`, `verifier-service`,
`issuer-service`, `wallet-service` (or `scripts/start-all-services.ps1`). The verifier needs
`VERIFIER_DOMAIN`, `JWT_SECRET` and `ADMIN_API_KEY` (≥ 32 bytes; `openssl rand -base64 48`), or
`NODE_ENV=development` for random dev values; and `ISSUER_PUBLIC_KEYS` to verify any proof.
Every service needs `HALP_DATA_DIR` (state survives restarts); the verifier `VERIFIER_REGISTRY_KEY` and
the registry `REGISTRY_VERIFIERS` (generate the pair with
`node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"`); the issuer
`ISSUER_POLICY_SECRET` and `ISSUER_IDENTITY_ATTRIBUTE`. Verifiers also need `VK_SHA256` (the value in
`verifier-service/circuits/verification_key.sha256`).

---

## 10. Remaining work (Stage 5/6)

```
ISSUANCE (once per credential)
  wallet:  ms (128-bit, keytar)  ──holderCommit──►  {C = h0^s'·h1^ms, PoK}
  issuer:  verify PoK, vet attributes, blindSign  ──►  {A, e, s''}, pk
  wallet:  unblind → (A, e, s) over [ms, attrs], verify, store {VC, sig, pk}

LOGIN (every session, per domain)
  wallet:   domain = loginDomain(verifierUrl, challenge)      (verifier origin; mismatch → refuse)
  verifier ──► {challengeId, challenge, domain = VERIFIER_DOMAIN, registryRoot}
  registry ──► non-membership witness for Nf
  wallet:   nonce, P, Nf ; proveAuth({context = the challenge record, purpose 'login', issuerPk})   [done, G-5]
            Groth16 (Leg B) on fresh C_bj with snarkLegBInputs (challenge binding, registryRoot)     [done]
  wallet ──► {challengeId, package: toWire(pkg), proof, publicSignals}    (no r)                  [done, G-6]
  verifier: verifyLoginRequest(body, {purpose 'login', ISSUER_PUBLIC_KEYS, vk, VERIFIER_DOMAIN})   [done, G-5]
            → JWT (jwtManager.sign, sub = pseudonym) + sessionTracker.recordSession              [Stage 6]

REVOCATION
  admin / IDS / proven self-ban [done, G-2] ──► signed write into the verifier's own domain tree [done, G-1]
```

1. Issuer `/credentials/request` + `/approve`: accept `BlindCommitMsg`, return `PartialSigMsg`; wallet keeps `s'` until approval, then unblinds. `/approve` must call `issuancePolicy().recordIssued(idKey, …)` and issuer-side revocation `recordRevoked` (R-2); persist the request queue (`openLog`).
2. Move the Groth16 glue out of `e2e-halp.mjs` into an SDK module; wire it into `wallet-service /authenticate`. The request must carry the **verifier URL**, not a domain: derive the domain with `loginDomain(verifierUrl, challenge)` and refuse on `DomainMismatchError` (G-12). The wallet-service makes the HTTPS call itself, so it sees the real host.
3. Implement `/proof/verify/hybrid`: call `verifyLoginRequest(body, {purpose: 'login', …})` (it already consumes the challenge, checks the domain, the pinned issuer keys, Groth16 and the registry), feed the IDS on failure like `/admin/self-revoke`, then `sessionTracker.recordSession` + `jwtManager.sign`. Set `ISSUER_PUBLIC_KEYS`.
4. Feed the registry's real tree into the wallet's non-membership witness; update the wallet and verifier UIs.
5. Open: R-2 permanent fix (decide on `docs/r2-identity-bound-ms.md`, then build), R-3 multi-party ceremony (pinning is done; a new setup means a new `VK_SHA256`; since the BLS12-381 port it includes HALP's own phase 1, `docs/defect-remediation-plan.md` §5); the Stage 6 SDK prover must prove only through `openPinnedProver` (pin, δ check and a self-check of every proof, G-15); and the UIs: the verifier UI's self-revoke form still sends the old `{nullifier, domain}` body, and the registry UI's register form is unsigned — both now refused.
