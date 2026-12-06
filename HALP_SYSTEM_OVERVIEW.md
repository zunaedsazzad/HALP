# HALP — End-to-End System Overview

> Written 2026-12-07 from a read of the current source tree (not from older docs).
> Statements about bugs/gaps come from reading the code; the HTTP services were **not** run
> to produce this document. File references are relative to the repo root.

---

## 0. The one thing to know first: there are TWO systems in this repo

The repo contains two parallel implementations of HALP that share the Groth16 circuit but
otherwise differ in almost every component.

| | **Stack L — "Legacy / live demo"** | **Stack N — "Option 1 / new"** |
|---|---|---|
| Where it runs | The HTTP services: `issuer-service`, `wallet-service`, `verifier-service`, `registry-service`, `frontend-demo` | In-process only: `wallet-sdk/src/{bbs-noble, blind-issuance, babyjub-noble, crossgroup-bounded, auth-orchestrator}.ts`, driven by `wallet-sdk/e2e-halp.mjs` and the SDK tests |
| BBS+ library | `@mattrglobal/bbs-signatures` (byte messages, no blind signing) | `bbs-noble.ts` — hand-rolled BBS+ on `@noble/curves` (blind signing, hidden-message proof) |
| What the issuer signs as `message[0]` | A **Baby JubJub commitment** `C = ms·G + r·H` (static, 64 bytes) | The **master secret `ms` itself**, blind-signed (issuer never sees it) |
| How BBS+ and SNARK are tied together | Reveal `C` from BBS+ and compare to SNARK public input, plus `bbsFingerprint = Poseidon(BBS+ proof bytes)` | **Leg C** cross-group equality proof + one shared Fiat–Shamir challenge over all legs |
| Cross-domain unlinkability | **Broken** — `C` is static and is revealed every login | Holds — `C_bj` is freshly blinded every session |
| Status | Wired end-to-end over HTTP, but has functional bugs (§9) | Cryptographically complete and tested, **not wired into any HTTP service** |

**To finalize the system you keep Stack N's cryptography and rewire the HTTP services to it.**
§8 lists every duplicate and which one to keep.

---

## 1. Actors, processes and ports

| Actor | Process / code | Port | Holds (long-term state) |
|---|---|---|---|
| **Issuer** | `issuer-service` (Fastify) | 3001 | BBS+ issuer key pair (in memory, generated on first approval), issuer DID, pending/approved requests (in memory) |
| **Verifier / Relying party** | `verifier-service` (Fastify) | 3002 | Groth16 verification key, live challenges, seen session nonces, session table (pseudonym→nullifier), IDS counters, revocation log, JWT signing key |
| **Registry** | `registry-service` (Fastify) | 3003 | One global **indexed Merkle tree** (height 20, Poseidon) of *revoked* nullifiers |
| **Wallet (holder)** | `wallet-service` (Express) + `wallet-sdk` library | 3004 | Master secret `ms` (keytar / in-memory fallback, AES-GCM), credentials (in-memory `Map`) |
| Demo UI | `frontend-demo` (Next.js) | 3000 | nothing; proxies to issuer / verifier / wallet |
| Circuit | `circuits/halp-auth.circom` → `circuits/build/*` | — | `halp-auth.wasm`, `halp-auth_final.zkey`, `verification_key.json` (copied to `wallet-sdk/circuits/` and `verifier-service/circuits/`; currently byte-identical) |

---

## 2. Glossary — every value, who creates it, where it goes

| Symbol | What it is | Created by | Leaves the wallet? |
|---|---|---|---|
| `ms` | Master secret, uniform in `[0, 2^128)` (`FieldOperations.MS_BITS = 128`; circuit allows ≤129 bits) | Wallet, once per holder (`MasterSecretManager.generateMasterSecret`) | **Never** |
| `r` / `blindingFactor` | Pedersen blinding for the Baby JubJub commitment | Wallet. Stack L: once at issuance. Stack N: fresh every login | Never (private SNARK input) |
| `C = (Cx, Cy)` / `C_bj` | Baby JubJub Pedersen commitment `ms·G_jub + r·H_jub` | Wallet | Yes — SNARK public input. Stack L: also signed by issuer and revealed in BBS+ |
| `domainHash` | `Poseidon(domain string chunks)` | Wallet (verifier knows the domain) | Stack L: no (private SNARK input; verifier trusts it via the pseudonym only). Stack N: yes, bound into the challenge |
| `sessionNonce` | Random field element per login | **Wallet** | Yes — SNARK public input |
| `P` pseudonym | `Poseidon(ms, sessionNonce, domainHash)` — new every login | Wallet | Yes |
| `Nf` nullifier | `Poseidon(ms, domainHash) mod 2^252` — **same every login to the same domain**, different across domains | Wallet | Yes |
| `challenge`, `challengeId` | Random 32-byte value + id, single-use, TTL'd | Verifier (`ChallengeManager.generateChallenge`) | Sent to wallet, echoed back |
| `registryRoot` | Root of the revoked-nullifier tree | Registry; verifier copies it into the challenge | Public |
| Non-membership witness | `lowNullifier, lowNullifierNextValue, lowNullifierNextIdx, siblings[20], pathIndices[20]` | Registry (`POST /merkle/proof`) | Private SNARK input |
| `bbsFingerprint` | Stack L only: `Poseidon(BBS+ proof bytes)`, or `0…0` when no BBS+ proof | Wallet | SNARK public input. Stack N sets it to `0` (superseded) |
| BBS+ signature | Stack L: mattr signature over `[C, …VC fields]`. Stack N: `(A, e, s)` over `[ms, …VC field scalars]` | Issuer (Stack N: issuer produces `(A,e,s'')`, wallet unblinds) | No; only proofs derived from it leave |
| Session token | JWT `{pseudonym, domain, revealedAttributes}` 1 h | Verifier (`jwt-manager`) | Given to wallet |

**Circuit statement** (`circuits/halp-auth.circom`, `HalpAuth(20, 129)`), 8 public inputs in this order:
`[pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, bbsFingerprint, sessionNonce]`. It proves:

1. `pseudonym == Poseidon(ms, sessionNonce, domainHash)`
2. `nullifier == low252bits(Poseidon(ms, domainHash))`
3. `C == ms·G_jub + r·H_jub` with `ms < 2^129` (`Num2Bits(129)` — this range check is also what keeps Leg C sound, see §6.4)
4. `nullifier` is **not** in the indexed tree with root `registryRoot` (`low < Nf < next` + Merkle path)
5. `challenge`, `bbsFingerprint`, `sessionNonce` are bound into the proof (dummy square constraints)

---

## 3. One-time setup

| Step | Who | What is generated | Where it ends up |
|---|---|---|---|
| Compile circuit + Groth16 setup | Developer (`circuits/build-circuit.sh`, `npm run setup -- --skip-ptau`) | `.r1cs`, `.wasm`, `_0.zkey` → `_final.zkey`, `verification_key.json` (Hermez ptau 2^16) | `circuits/build/`, then **manually copied** to `wallet-sdk/circuits/` and `verifier-service/circuits/` |
| Public params | `wallet-sdk/setup-params.ts` / `public-parameters.ts` | `public-parameters.json` (Baby JubJub `G`, `H`) | repo root and `issuer-service/` (two copies) |
| Issuer DID | issuer `did-manager` + `key-manager` | `did:local:…` + RSA/PEM key | in memory |
| Issuer BBS+ keys | Stack L: `bbs-plus-signer.generateKeyPair()` lazily at first approval. Stack N: `blind-issuance.issuerKeyGen()` | BLS12-381 `sk`, `pk ∈ G2` | in memory (lost on restart → old credentials become unverifiable) |
| Registry tree | `registry-service` boot (`IndexedMerkleTree.initialize`) | empty tree, root = Poseidon of zero leaves | in memory |
| Holder master secret | wallet, first use | `ms` | keytar, AES-256-GCM, key derived from a **constant string** (§9, G-3) |

---

## 4. Issuance

### 4.1 Stack L — issuance as wired today

There are **three** issuance flows in the issuer service. Only (c) is the "HALP" one.

| Flow | Endpoint(s) | Message[0] | Purpose |
|---|---|---|---|
| (a) Direct | `POST /credentials/issue` | — (plain VC fields) | Legacy, no approval, no holder binding. Used by `frontend-demo/app/api/issue` |
| (b) Standard request | `POST /credentials/request` → issuer UI `POST /credentials/approve` → wallet polls `GET /credentials/request-status/:id` | — | Approval flow, holder identified by DID, no holder binding |
| (c) Anonymous request | `POST /credentials/request-anonymous` → `POST /credentials/approve` → poll | Baby JubJub commitment `C` | HALP: credential bound to `ms` |

**Flow (c), step by step**

```mermaid
sequenceDiagram
  participant U as User / UI
  participant W as wallet-service :3004
  participant I as issuer-service :3001
  U->>W: POST /api/wallet/request-credential-anonymous {holderDid, credentialType, claims, issuerUrl}
  Note over W: anonymous-credential-requester.ts<br/>1. ensure ms (MasterSecretManager)<br/>2. issuance pseudonym = deriveContextPseudonym(holderDid, "credential:<type>")<br/>3. (Cx,Cy,r) = CommitmentProtocol.createCommitment(ms)<br/>4. Schnorr PoK of (ms,r) for C, context "credential:<type>"<br/>5. encryptedClaims = AES-GCM(claims, key = sha256(issuerPublicKey))<br/>6. claimsHash = sha256(claims JSON)
  W->>I: POST /credentials/request-anonymous {pseudonym, commitment(128 hex), commitmentProof, credentialType, encryptedClaims, claimsHash, nonce, timestamp}
  Note over I: commitment-verifier.ts<br/>- C on Baby JubJub curve?<br/>- verify Schnorr PoK<br/>- decrypt claims (key = sha256(ISSUER_PRIVATE_KEY))<br/>- check claimsHash<br/>→ queue as pending, subject = nym:<pseudonym>
  I-->>W: {requestId, status: pending}
  U->>I: Issuer clicks Approve → POST /credentials/approve {requestId}
  Note over I: build W3C VC (subject id = nym:<pseudonym>)<br/>messages = [C bytes, @context, id, type, issuer, validFrom, (validUntil), subject.id, "k:v"...]<br/>bbsSignature = mattr blsSign(keyPair, messages)
  W->>I: GET /credentials/request-status/:id (polling via GET /api/wallet/check-request/:id)
  I-->>W: {verifiableCredential (proof.type BbsBlsSignature2020), bbsSignature, bbsPublicKey, messageLabels}
  Note over W: store {credential, bbsSignature, commitmentX/Y/Hex, blindingFactor, issuerPublicKey} in memory Map
```

**What is transferred (flow c)**

| Hop | Payload | Secret content? |
|---|---|---|
| wallet → issuer | issuance pseudonym, `C`, Schnorr proof `(T, challenge, s_ms, s_r)`, encrypted claims, claims hash, nonce | No `ms`, no `r` |
| issuer → wallet | VC JSON, BBS+ signature, issuer BBS+ public key, message labels | — |

**Known breakages on this path** (details in §9): the wallet-side requester calls the SDK with the wrong
signatures (missing `await`, wrong arguments) and sends a proof shape the issuer doesn't parse; claims
encryption uses different default keys on the two sides; and the wallet never stores the real `r`.

### 4.2 Stack N — blind BBS+ issuance (the one to keep)

Code: `wallet-sdk/src/blind-issuance.ts` over `wallet-sdk/src/bbs-noble.ts`. Exercised by
`wallet-sdk/test/blind-issuance.test.ts` and `wallet-sdk/e2e-halp.mjs`. **Not exposed over HTTP yet.**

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
`messageToScalar(credentialToMessages(VC)[i])` using `bbs-proof-utils.ts`.

There is **no Baby JubJub commitment at issuance** in Stack N — it only appears at login, freshly blinded.

---

## 5. Authentication — Stack L (as wired today)

Two verifier endpoints exist. The live wallet uses `/proof/verify/hybrid`; the frontend's `api/auth`
route proxies to the older `/auth/verify`.

```mermaid
sequenceDiagram
  participant U as UI
  participant W as wallet-service :3004 (+ wallet-sdk)
  participant V as verifier-service :3002
  participant R as registry-service :3003
  U->>W: POST /api/wallet/authenticate {credentialId, domain, holderDid, revealedAttributes[]}
  W->>V: POST /auth/challenge {domain}
  V->>R: GET /merkle/root
  R-->>V: root
  V-->>W: {challengeId, challenge, domain, registryRoot, circuitId, expiresAt}
  Note over W: hybrid-proof-generator.generateHybridProof<br/>1. sessionNonce ←$<br/>2. ms = MasterSecretManager.get(holderDid); r = stored blindingFactor<br/>3. domainHash = Poseidon(domain)<br/>4. P = Poseidon(ms, nonce, domainHash); Nf = Poseidon(ms, domainHash)
  W->>R: POST /merkle/proof {leaf: Nf, proofType: non-membership}
  R-->>W: {siblings, pathIndices, root, lowNullifier, lowNullifierNextValue, lowNullifierNextIdx}
  Note over W: 5. if revealedAttributes non-empty:<br/>   BBS+ proof (mattr blsCreateProof, nonce = challenge) revealing {0 (=C!)} ∪ requested<br/>   bbsFingerprint = Poseidon(proof bytes)  else bbsFingerprint = 0<br/>6. Groth16 fullProve(halp-auth.wasm/zkey) — on ANY error falls back to a fake "demo" proof
  W->>V: POST /proof/verify/hybrid HybridAuthPackage
  Note over V: proof-verification.ts + hybrid-verifier.ts<br/>a. IDS: blocked pseudonym/IP?<br/>b. challenge validateAndConsume (single use, TTL) + domain match<br/>c. sessionNonce ≠ 0 and not seen (10-min set)<br/>d. groth16.verify(vk, 8 public signals)<br/>e. if BBS+ proof: mattr blsVerifyProof (pk taken from the proof)<br/>f. binding: SNARK C == declared C; Poseidon(BBS+ bytes) == bbsFingerprint; revealed msg[0] == C<br/>g. registry: POST /nullifiers/check → used? and currentRoot == claimed root
  V->>R: POST /nullifiers/check {nullifier}
  R-->>V: {used, currentRoot}
  Note over V: on success: JWT {pseudonym, domain, revealedAttributes}, sessionTracker.record(P → Nf), ids.recordRequest
  V-->>W: {success, sessionToken, expiresAt, pseudonym, revealedAttributes, verificationDetails}
```

**`HybridAuthPackage` (wallet → verifier)**

```
{ challengeId, challenge, domain, pseudonym, nullifier, registryRoot, timestamp,
  hybridProof: {
    snarkProof: {pi_a, pi_b, pi_c, protocol, curve},
    publicInputs: {pseudonym, nullifier, commitmentX, commitmentY, registryRoot,
                   challenge, bbsFingerprint, sessionNonce},
    bbsProof?: {proof, revealedIndices, revealedMessages, issuerPublicKey, nonce},
    commitmentX, commitmentY } }
```

**The older endpoint `/auth/verify`** (`auth-verifier.ts` + `snark-verifier.ts`): challenge check →
registry root check → Groth16 verify → nullifier check → JWT. No BBS+ at all, and it accepts
client-supplied `publicSignals` verbatim (§9, L-7).

---

## 6. Authentication — Stack N (the one to keep)

Code: `wallet-sdk/src/auth-orchestrator.ts` (Legs A + C, shared challenge) + the unchanged circuit
(Leg B). End-to-end harness: `wallet-sdk/e2e-halp.mjs`. Not wired into `wallet-service`/`verifier-service`.

### 6.1 The three legs

| Leg | Curve | Code | Proves | Output size (last measured) |
|---|---|---|---|---|
| **A** — credential | BLS12-381 | `bbs-noble.proveHiddenCommit / proveHiddenFinish / verifyHidden` | "I hold an issuer signature `(A,e,s)` over `[ms, attrs…]`"; reveals chosen attributes, **never index 0 (`ms`)**; exposes the response `sMs = ρ_ms + c·ms` | ~656 B |
| **B** — identity & revocation | BN254 (Groth16) | `circuits/halp-auth.circom` via `snarkjs` | §2 circuit statement, against a **fresh** `C_bj` | ~1.3 KB (JSON) |
| **C** — cross-group link | BLS12-381 G1 + Baby JubJub | `crossgroup-bounded.ts` (`PARAMS_DEFAULT = {t:128, λc:16, λs:88, R:8}`) | The `ms` in Leg A equals the `ms` committed in `C_bj`: `P_bls = ms·G_bls + τ·H_bls` and `C_bj = ms·G_bj + ρ·H_bj` with an un-reduced integer response `z = k + c_i·ms`, range-checked | ~1.5 KB |

### 6.2 Flow

```mermaid
sequenceDiagram
  participant W as Wallet
  participant V as Verifier
  participant R as Registry
  W->>V: request challenge (domain)  [to be wired]
  V-->>W: challengeId, challenge, registryRoot
  W->>R: non-membership witness for Nf  [e2e currently uses an empty tree]
  Note over W: sessionNonce ←$ ; P = Poseidon(ms,nonce,domainHash) ; Nf = Poseidon(ms,domainHash) mod 2^252
  Note over W: proveAuth():<br/>1. Leg A round-1 commitments (Aprime, Abar, d, C1, C2) + nonce ρ_ms<br/>2. Leg C round-1: fresh r → C_bj, P_bls, per-rep T's (reusing ρ_ms)<br/>3. c = SHA256("HALP_AUTH_V1" ‖ LegA commits ‖ LegC bytes ‖ P ‖ Nf ‖ domainHash ‖ nonce) mod ℓ<br/>4. Leg A responses → sMs ; Leg C responses use the same sMs
  Note over W: snarkLegBInputs(pkg) → Groth16 prove with commitmentX/Y = C_bj, blindingFactor = r,<br/>challenge = H(LegC transcript), bbsFingerprint = 0
  W->>V: AuthPackage {legA, legC, commitmentX/Y, pseudonym, nullifier, domainHash, sessionNonce, revealedScalars} + Groth16 proof + publicSignals
  Note over V: verifyAuth(pk_issuer, pkg, snarkC):<br/>recompute c from LegA commits + LegC transcript + public values<br/>verifyHidden (Leg A) → sMs<br/>verify Leg C with (c, sMs)<br/>C_bj == pkg.commitment == SNARK publicSignals[2,3]<br/>then groth16.verify(vk, publicSignals)<br/>then registry: Nf not revoked, root current
```

Note that `blindingFactorHex` (`r`) is a field of the in-memory `AuthPackage` so the wallet can feed
the SNARK; it **must be stripped** before the package is sent over the wire.

### 6.3 What is transferred at login (Stack N)

| Item | Public? | Linkable across logins? |
|---|---|---|
| Leg A proof (randomized `A'`, `Ā`, `d`, commitments, responses), revealed attribute scalars | yes | No (re-randomized each time); revealed attributes are as linkable as their values |
| Leg C proof incl. `C_bj`, `P_bls` | yes | No (fresh `r`, `τ` each login) |
| Groth16 proof + 8 public signals | yes | `P` no; `Nf` **yes, within one domain only** (by design, for banning) |

### 6.4 Security notes carried over from the Leg C audit (2026-11-24)

* Leg C on its own is **not** sound at the claimed level: a prover can make `verifyCrossGroup`
  accept for different integers with probability ≈ 2^-8. The **whole system** remains sound
  because the circuit's `Num2Bits(129)` on `masterSecret` is the range proof the bounded
  technique needs. Do not relax that constraint, and fix the docstring's 2^-120 claim.
* `H_jub` comes from circomlib's test vectors, not a reproducible hash-to-curve.

---

## 7. Revocation / banning (Stack L, reused unchanged by Stack N)

```
Admin (x-admin-key) ─► POST /admin/revoke {pseudonym | nullifier, domain, reason}
                         │  pseudonym → nullifier via sessionTracker (in-memory, TTL)
IDS auto-ban ────────────┤  (rate limit per pseudonym; failed-proof / replay streak per IP)
User self-ban ───────────┤  POST /admin/self-revoke {nullifier, domain}   (no proof required!)
                         ▼
              revocation-manager.revoke() ─► registry POST /nullifiers/register {nullifier, domain, pseudonym}
                                                   └─► IndexedMerkleTree.addLeaf(Nf) → new root
Next login: the wallet can no longer produce a non-membership proof for Nf → SNARK fails,
and /nullifiers/check returns used=true.
```

Normal successful logins **do not** add anything to the tree (the nullifier is static per domain).

---

## 8. Every component with more than one implementation

"Keep" = recommended for the final system. Removing a file also means removing its export from
`wallet-sdk/src/index.ts` and rebuilding `wallet-sdk/dist/`.

### 8.1 Cryptographic building blocks

| Concern | Implementations | Keep | Remove / notes |
|---|---|---|---|
| **BBS+ signatures** | (1) `@mattrglobal/bbs-signatures` — used in `issuer-service/src/services/bbs-plus-signer.ts`, `wallet-sdk/src/hybrid-proof-generator.ts`, `verifier-service/src/services/hybrid-verifier.ts`, `verifier-service/src/routes/proof-verification.ts`. (2) `wallet-sdk/src/bbs-noble.ts` | **bbs-noble** (only one with blind signing + hidden-`ms` response) | Remove mattr usage everywhere and the dependency |
| **Issuance protocol** | (1) `/credentials/issue` direct. (2) `/credentials/request` standard. (3) `/credentials/request-anonymous` + Baby JubJub commitment + Schnorr (`commitment-verifier.ts`, `commitment-protocol.ts`, `anonymous-credential-requester.ts`). (4) `blind-issuance.ts` | **blind-issuance.ts** behind new HTTP routes | Remove (1), (3); (2) only if you still want a non-anonymous demo |
| **Cross-group link (Leg C)** | (1) `crossgroup-bounded.ts` (~12 ms). (2) `crossgroup-eq-bits.ts` (~13.7 s, 97.8 KiB) | **bounded** | Keep bits only as the paper's measured baseline (`bench-pic.js`, `LEGC=bits`); not in production paths |
| **SNARK↔BBS+ binding** | (1) reveal `C` as BBS+ msg[0] + compare. (2) `bbsFingerprint = Poseidon(BBS+ bytes)`. (3) shared Fiat–Shamir challenge (`auth-orchestrator.ts`) | **(3)** | (1) is the unlinkability bug; (2) is redundant under (3) — `bbsFingerprint` stays a circuit input set to 0 unless you re-run setup |
| **Baby JubJub arithmetic** | (1) `wallet-sdk/src/babyjub-commitment.ts` (circomlibjs, ~7 ms/mul). (2) `wallet-sdk/src/babyjub-noble.ts` (@noble, 25× faster, tested bit-identical) | **babyjub-noble** | Remove (1) once Stack L code is gone |
| **Pedersen commitment API** | (1) `commitment-protocol.ts` (+Schnorr PoK, issuance-time). (2) inside `crossgroup-bounded.ts` (login-time, fresh) | **(2)** | Remove (1) |
| **Poseidon** | (1) `wallet-sdk/src/poseidon-hash.ts`. (2) `verifier-service/src/utils/poseidon-hash.ts`. (3) inline in `registry-service/.../indexed-merkle-tree.ts`. (4) inline in `e2e-halp.mjs`. All circomlibjs | **one shared module** (wallet-sdk's) imported by verifier & registry | Must stay circomlibjs-compatible with the circuit |
| **BBS+ message serialization** (VC → messages) | (1) `issuer-service/.../bbs-plus-signer.ts::credentialToMessages`. (2) `wallet-sdk/src/bbs-proof-utils.ts`. (3) `verifier-service/.../proof-verification.ts::vcToMessages` (with optional commitment prefix) | **bbs-proof-utils.ts** (already what `blind-issuance` uses) | Delete (1), (3); they must be byte-identical today and can silently drift |
| **Circuit artifacts** | `circuits/build/`, `wallet-sdk/circuits/`, `verifier-service/circuits/` (identical copies now) | **circuits/build/** as the single source | Replace the copies with a path/env var, or a copy step in the build |
| **Public parameters** | `public-parameters.json` (root) and `issuer-service/public-parameters.json`; `public-parameters.ts` manager; hard-coded constants in circuit / `babyjub-noble.ts` / `e2e-halp.mjs` | constants in `babyjub-noble.ts` (asserted against the circuit at load) | JSON files + manager only exist for the Stack L commitment |

### 8.2 Wallet-side orchestration

| Concern | Implementations | Keep | Remove / notes |
|---|---|---|---|
| **Proof generator** | (1) `proof-generator.ts` (stub). (2) `auth-proof-generator.ts` (SNARK-only, older). (3) `hybrid-proof-generator.ts` (Stack L, live). (4) `auth-orchestrator.ts` + Groth16 glue in `e2e-halp.mjs` | **(4)** — move the Groth16 glue from `e2e-halp.mjs` into the SDK (e.g. `auth-session.ts`) | Remove (1)(2)(3) |
| **Credential storage** | (1) `credential-manager.ts` (stub). (2) `credential-manager-v2.ts`. (3) `credential-manager-enhanced.ts`. (4) in-memory `Map` in `wallet-service/src/routes/wallet.ts` | one store holding `{VC, (A,e,s), issuer pk}` | (1)(2)(3) are unused by the services |
| **Pseudonym derivation** | (1) `pseudonym-deriver.ts` (stub). (2) `MasterSecretManager.deriveContextPseudonym` (issuance-time pseudonym). (3) `Poseidon(ms, nonce, domainHash)` in the proof generators | **(3)** | (1) dead; (2) only needed by the Stack L anonymous request — blind issuance doesn't need it |
| **Nullifier derivation** | `nullifier-manager.ts`, `PoseidonHash.deriveNullifier`, inline in `e2e-halp.mjs` | one function (must apply the `mod 2^252` mask) | |
| **Master secret** | `master-secret-manager.ts` (keytar + in-memory fallback); mock in `anonymous-credential-requester.ts`; `bbs.randScalar() % 2^t` in `e2e-halp.mjs` | `master-secret-manager.ts` | Remove the mock |

### 8.3 Verifier-side

| Concern | Implementations | Keep | Remove / notes |
|---|---|---|---|
| **Login verification endpoint** | (1) `POST /auth/verify` (`auth-verifier.ts` + `snark-verifier.ts`). (2) `POST /proof/verify/hybrid` (`hybrid-verifier.ts`). (3) `AuthOrchestrator.verifyAuth` (SDK, not exposed) | **(3)** inside a rewritten (2) | Remove (1) entirely (see L-7) |
| **Plain VC verification** | `POST /proof/verify` (W3C structure + optional mattr `blsVerify`) | only if you need non-anonymous VC checks | |
| **Challenge GET vs POST** | `POST /auth/challenge` and legacy `GET /auth/challenge` | POST | Remove GET |
| **Session tokens** | `verifier-service/src/services/jwt-manager.ts` (used); `issuer-service/src/services/jwt-manager.ts` (unused) | verifier's | Remove issuer's |

### 8.4 Demo / test scaffolding

| Item | Notes |
|---|---|
| `frontend-demo` | Calls `/credentials/issue` (direct) and `/auth/verify` (old endpoint). Needs updating or removal |
| `wallet-service/public`, `issuer-service/public`, `verifier-service/public`, `registry-service/public` | Static demo UIs for Stack L |
| `scripts/*.ps1`, `scripts/test-bbs-e2e.js`, `scripts/generate-real-proof.js` | Stack L tests (PowerShell; mattr BBS+) |
| `wallet-sdk/e2e-halp.mjs`, `bench-*.mjs`, `gen-paper-tables.mjs`, `wallet-sdk/test/*.test.ts` | Stack N tests and evaluation — keep |
| `_option1_backups/`, `wallet-sdk/_tbuild/` | Throwaway |

---

## 9. Defects found while reading (fix or delete with the code they live in)

Stack L — most disappear once Stack L is removed:

| # | Where | Problem |
|---|---|---|
| L-1 | `wallet-service/src/services/anonymous-credential-requester.ts` | Calls `createCommitment(ms, [])` without `await` and reads `.commitment` (SDK returns a Promise of `{Cx, Cy, commitmentHex, blindingFactor}`); calls `generateProof` with the wrong argument list; sends `{challenge, responses, T}` but the issuer expects `{Cx, Cy, Tx, Ty, challenge, s_ms, s_r, nonce}`. Anonymous issuance over HTTP should fail at this point. If the SDK import fails, a mock produces a 64-hex "commitment" that the issuer rejects (needs 128) |
| L-2 | same + `issuer-service/src/routes/credential-issuance.ts` | Claims "encrypted to the issuer" use AES key `sha256(issuerPublicKey)` — anyone with the public key can decrypt. Defaults also differ (`'default-issuer-public-key'` vs `'default-issuer-private-key'`) so decryption fails unless both env vars are set equal |
| L-3 | `wallet-service/src/routes/wallet.ts` `/check-request` | Stores `blindingFactor = data.blindingFactor || random` — the issuer never returns `r`, and the wallet never kept its own, so the stored `r` doesn't open `C`. Groth16 witness generation then fails |
| L-4 | `wallet-sdk/src/hybrid-proof-generator.ts` | On any SNARK error, silently returns a fake "demo" proof; on registry error, uses a placeholder Merkle proof. Failures surface later as "SNARK proof verification failed" |
| L-5 | `hybrid-proof-generator.ts::generateBBSSelectiveProof` | Always reveals index 0 (static `C`) → cross-domain linkability (the original bug). The verifier's comments claim this was removed; the generator still does it |
| L-6 | `verifier-service/src/services/hybrid-verifier.ts` | (a) BBS+ issuer public key is taken **from the proof** — not pinned to a trusted issuer, so a self-made issuer key passes. (b) With no revealed attributes there is **no BBS+ proof at all**, so the login only proves knowledge of *some* `ms` — no credential is checked |
| L-7 | `verifier-service/src/services/snark-verifier.ts` via `/auth/verify` | Uses client-supplied `publicSignals` verbatim without matching them to the body's pseudonym/nullifier/challenge → a single valid old proof can be replayed with any fresh challenge |
| L-8 | `challenge-manager.ts` | If the registry is down, uses a hard-coded placeholder root instead of failing |

Apply to both stacks (keep after cleanup):

| # | Where | Problem |
|---|---|---|
| G-1 | `registry-service/src/routes/nullifier-check.ts` | `POST /nullifiers/register` is unauthenticated: anyone who has seen a nullifier (it is public in every login) can ban that user |
| G-2 | `verifier-service/src/routes/revocation.ts` | `/admin/self-revoke` needs no proof of knowledge of `ms`; admin key defaults to `halp-admin-dev-key` |
| G-3 | `wallet-sdk/src/master-secret-manager.ts` | `ms` encryption key is derived from a constant string — encryption at rest provides no protection |
| G-4 | all services | All state (issuer keys, credentials, challenges, tree, sessions) is in memory; a restart invalidates issued credentials |
| G-5 | Stack N (`e2e-halp.mjs`) | The verifier's challenge is **not** bound: SNARK `challenge = H(Leg C transcript)`, `sessionNonce` is wallet-chosen, and the shared FS challenge doesn't include a verifier nonce. When wiring, hash the verifier's `challenge` into `authChallenge(...)` and set the SNARK `challenge` input to it |
| G-6 | Stack N | `AuthPackage.blindingFactorHex` must not be serialized to the verifier |
| G-7 | `crossgroup-bounded.ts` docstring | Claims 2^-120 standalone soundness; actual is 2^-8 (system soundness relies on the circuit's `Num2Bits(129)`) |

---

## 10. Target final system (after cleanup)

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

Remaining work to get there:
1. HTTP routes for blind issuance (issuer: accept `BlindCommitMsg`, return `PartialSigMsg`; wallet: keep `s'` between request and approval, then unblind).
2. Move the Groth16 glue out of `e2e-halp.mjs` into an SDK module; wire it into `wallet-service /authenticate`.
3. Rewrite `/proof/verify/hybrid` around `verifyAuth` + `groth16.verify`, with a pinned issuer key and the verifier challenge bound (G-5).
4. Delete the "Remove" column of §8, consolidate Poseidon and message serialization, single copy of circuit artifacts.
5. Fix G-1 … G-7.
