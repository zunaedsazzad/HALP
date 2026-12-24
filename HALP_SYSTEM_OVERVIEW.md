# HALP — System Overview and Protocol Flow

> **Matches the code of 2026-12-23** (commit `4d3ab70`, branch `ban-model-a`). Every formula, message field and
> check below was read from the code; file names are given so that you can look them up.
> `HALP_SYSTEM_OVERVIEW.pdf` is **older** and describes a design that no longer exists (BN254, ban tree).
> History: §8 (defects) and [docs/implementation-record.md](docs/implementation-record.md). The very old
> two-stack design is at git tag `stack-l-final`. File paths are relative to the repo root.

## How to use this file for the paper

| Paper part | Read |
|---|---|
| System model, actors, trust | [HALP in one page](#halp-in-one-page), §1 |
| Notation table | §2.1 – §2.3 |
| Setup | §3 |
| Issuance protocol | §4 |
| Login protocol (the main flow) | §5.1 – §5.6 |
| Revocation protocol | §6 |
| Security discussion | §5.7 – §5.10 |
| Implementation status and limits | §0, §10 |

**Easy mistakes when writing** (the older draft has some of them):

| Do not write | Write |
|---|---|
| "The SNARK proves that the holder is not banned" | The verifier looks `Nf` up in its ban list. The SNARK proves nothing about bans (§6) |
| "Groth16 over BN254", "Baby JubJub" | Groth16 over BLS12-381; `C_bj` is a **Jubjub** point (only the name `bj` is old) |
| "Standard (CFRG) BBS" | HALP's own BBS+ implementation. Moving to the CFRG standard is planned (§10) |
| "HALP is post-quantum secure" | Only **privacy** is argued against quantum computers. Forgery is not prevented (§5.9) |
| "Everlasting" or "perfect" unlinkability | Computational: it rests on the Poseidon hash (§5.9) |
| "Leg C alone proves that the secrets are equal" | Leg C **with** the circuit's range check proves it (§5.8) |
| "Users log in over HTTP" | The protocol runs end to end in one process; the HTTP login route answers 501 (§0) |

---

## HALP in one page

**Goal.** A person has one credential from an issuer and logs in to many websites with it. Each website sees a
stable ID for that person, so it can keep an account and ban it. Two websites cannot tell that their IDs belong
to the same person.

**Idea.** The credential contains a secret number `ms` that only the wallet knows. The ID for a website is a hash
of `ms` and the website's domain. The wallet proves in zero knowledge that the ID was made from the `ms` inside a
valid credential.

**Figure 1. The four parties.** Solid arrows are messages. The numbers give the order.

```mermaid
flowchart LR
  I["<b>Issuer</b><br/>checks who you are,<br/>signs the credential"]
  W["<b>Wallet</b><br/>holds the secret ms<br/>and the credential"]
  V["<b>Verifier</b><br/>the website"]
  R["<b>Registry</b><br/>one ban list<br/>per website"]

  W -- "1 · attributes + hidden ms" --> I
  I -- "2 · blind signature" --> W
  V -- "3 · one-time challenge" --> W
  W -- "4 · ID + three proofs" --> V
  V -- "5 · is this ID banned?" --> R
  R -- "6 · yes / no" --> V

  classDef issuer fill:#ede9fe,stroke:#7c3aed,color:#1f2937
  classDef wallet fill:#ccfbf1,stroke:#0f766e,color:#1f2937
  classDef verifier fill:#dbeafe,stroke:#1d4ed8,color:#1f2937
  classDef registry fill:#fef3c7,stroke:#b45309,color:#1f2937
  class I issuer
  class W wallet
  class V verifier
  class R registry
```

Steps 1–2 happen **once** per credential (§4). Steps 3–6 happen at **every login** (§5).

**The three proofs of a login ("legs").** All three are tied to the same website and the same challenge.

| Leg | Says | Technique |
|---|---|---|
| **A** | "I hold a credential signed by this issuer. Here are the attributes I choose to show." | BBS+ proof |
| **B** | "This ID is the hash of my secret and your domain." | Groth16 SNARK |
| **C** | "The secret in A and the secret in B are the same number." | Cross-group equality proof |

**Figure 2. Why two websites cannot link a person.** One secret gives unrelated-looking IDs.

```mermaid
flowchart LR
  MS(["one person<br/>secret ms"])
  MS --> H1["Poseidon(ms, bank)"] --> N1["ID at the bank<br/>7f3a…"]
  MS --> H2["Poseidon(ms, news)"] --> N2["ID at the news site<br/>c91e…"]
  N1 -.-> X{{"same person?<br/>cannot tell<br/>without ms"}}
  N2 -.-> X

  classDef secret fill:#fee2e2,stroke:#b91c1c,color:#1f2937
  classDef calc fill:#f1f5f9,stroke:#475569,color:#1f2937
  classDef pub fill:#dcfce7,stroke:#15803d,color:#1f2937
  class MS secret
  class H1,H2,X calc
  class N1,N2 pub
```

(The two ID values are made up. The real input is `domainHash`, a hash of the domain; see §2.3.)

---

## 0. State of the system — what works today

**In short:** the cryptographic protocol is complete and runs end to end in tests. The four services run, but the
HTTP routes for issuing a credential and logging in are not connected yet.

There is one implementation: the hidden-`ms` cross-group design ("Option 1"; design notes in
[docs/option1_hidden_ms_link_proof.md](docs/option1_hidden_ms_link_proof.md)).

| Part | Status |
|---|---|
| Cryptography — `wallet-sdk/src/{bbs-noble, blind-issuance, jubjub-noble, crossgroup-bounded, auth-orchestrator}.ts` + `circuits/halp-auth.circom` | Complete and tested in-process (`wallet-sdk/test/*`, `wallet-sdk/e2e-halp.mjs`). Leg B on BLS12-381 since 2026-12-17, with a **dev-only** key (§3) |
| Evaluation — `wallet-sdk/bench-emit-csv.mjs`, `bench-verifier.mjs`, `gen-paper-tables.mjs`, `eval_figures/` | Measures this stack only |
| HTTP services — registry, challenge, revocation, DID, request queue, credential storage | Running |
| Verifier pipeline `verifyLoginRequest()` (§5.5, steps 2–6) | Implemented and tested; used by `/admin/self-revoke` (G-2). `/proof/verify/hybrid` will call it in Stage 6 |
| Session tracker (pseudonym→nullifier), JWT issuance | Hardened (G-9) but **not called yet** — the login route (Stage 6) issues them. IDS counters are fed by the self-revoke route only |
| Required configuration (all services refuse to start without it unless `NODE_ENV=development`, which uses random values / memory with loud warnings) | **all:** `HALP_DATA_DIR` (G-4). **verifier:** `VERIFIER_DOMAIN`, `JWT_SECRET` and `ADMIN_API_KEY` (≥ 32 bytes), `VERIFIER_REGISTRY_KEY` (Ed25519 seed, G-1b), `VK_SHA256` (pinned verification-key fingerprint, R-3); `ISSUER_PUBLIC_KEYS` for any proof verification (503 otherwise). **registry:** `REGISTRY_VERIFIERS` (domain → Ed25519 public key). **issuer:** `ISSUER_POLICY_SECRET`, `ISSUER_IDENTITY_ATTRIBUTE` (R-2) |
| Persistence (G-4) | Append-only JSONL logs in `HALP_DATA_DIR` (fsync per record, files 0600), replayed at boot: registry audit log (hash-chained), verifier challenges / nonces / sessions / revocations, wallet credentials, issuer issuance policy |
| HTTP issuance and login | **Not wired yet** — `/credentials/approve`, `/proof/verify/hybrid`, `/api/wallet/request-credential`, `/api/wallet/authenticate` answer **501** (§10) |

**Main properties:**

| Property | How it is achieved |
|---|---|
| Issuer never sees `ms` | Blind BBS+ issuance: `ms` is message 0, committed with a blinding `s'` |
| Cross-domain unlinkability | No value is shown that is the same at two domains: Leg A is re-randomised, `C_bj` is freshly blinded per session, `P` is per-session, `Nf` differs per domain. Argued against quantum computers in §5.9 |
| BBS+ ↔ SNARK binding | Leg C cross-group equality proof + one Fiat–Shamir challenge over Legs A and C |
| Revocation | Static per-domain nullifier `Nf`, public at login; the verifier refuses it if it is in its domain's ban list (not proved in the SNARK since 2026-12-23) |

---

## 1. Actors, trust and ports

### 1.1 Who does what

| Actor | Role in the protocol | Knows | Never learns |
|---|---|---|---|
| **Issuer** | Checks the person's attributes; signs them together with a hidden `ms` | The person's identity and attributes; its signing key `x` | `ms`, the site IDs `Nf`, where the credential is used |
| **Wallet (holder)** | Creates `ms`; asks for the credential; makes the login proofs | `ms`, the credential `(A, e, s)`, all random values | — |
| **Verifier (website)** | Issues challenges; checks proofs; decides who is banned | `Nf`, `P` and the attributes that were shown | `ms`, hidden attributes, the person's `Nf` at other sites |
| **Registry** | Stores one ban list per website; answers "is this `Nf` banned?" | `Nf`, `domainHash` and the time of every check | `ms`, attributes, credentials |

### 1.2 Who must be trusted, and for what

| Party | Trusted for | If it cheats |
|---|---|---|
| Issuer | Vetting people before signing | It can create fake people. It still cannot link logins |
| Verifier | Its own access decisions | It can refuse or ban anyone at **its own** site only |
| Registry | Correct answers to ban checks | It can hide a ban or block a user: its answers are not signed. It cannot invent a ban that would pass an audit of its log, because every logged ban carries the verifier's signature |
| Whoever ran the Groth16 setup | Destroying the setup secret | It can forge Leg B, so it can log in under false IDs. It cannot break privacy, because the wallet checks the key and each proof (§5.8) |

### 1.3 Who may work together

This is the collusion model. The formal proof is not written yet (`TODO.md`, plan Phase 7); the reasons below are
the argument it has to formalise.

| Working together | Can they link one person's accounts? | Why |
|---|---|---|
| Website + website | No | `Nf` values differ per site; computing one from another needs `ms` |
| Issuer + websites | No | The issuer never sees `ms`, and login values do not repeat anything from issuance |
| Registry + websites | Not from the values | The registry sees only `Nf`, `domainHash` and time. A shared registry could still **match login times** across sites |
| Any of them + a later quantum computer | Only by searching for `ms` | About 2^64 steps for one chosen person (§5.9) |

In every row, **attributes the person chose to show** and network data (IP address, timing) can still link logins.

### 1.4 Processes and ports

| Actor | Process / code | Port | Holds (long-term state) |
|---|---|---|---|
| **Issuer** | `issuer-service` (Fastify) | 3001 | Issuer DID, pending requests (in memory until Stage 5 reworks `/request`), issuance policy (one live credential per identity, HMAC-keyed, persisted, R-2). BBS+ key to come with blind issuance |
| **Verifier / Relying party** | `verifier-service` (Fastify) | 3002 | **`VERIFIER_DOMAIN`** (G-12), **`ISSUER_PUBLIC_KEYS`** (pinned, G-5), Groth16 verification key, live challenges, used session nonces, session table (pseudonym→nullifier), IDS counters, revocation log, `JWT_SECRET` (G-9), `ADMIN_API_KEY` (G-2) , `VERIFIER_REGISTRY_KEY` (G-1b) — state persisted in `HALP_DATA_DIR` (G-4) |
| **Registry** | `registry-service` (Fastify) | 3003 | **One ban list per domainHash** of *revoked* nullifiers; the Ed25519 public key of each domain's verifier (`REGISTRY_VERIFIERS`); a hash-chained audit log of every ban, replayed at boot (G-1b, G-4) |
| **Wallet (holder)** | `wallet-service` (Express) + `wallet-sdk` library | 3004 | Master secret `ms` (OS keychain, AES-256-GCM under a random keychain KEK, G-3; in-memory only with `NODE_ENV=development`), credentials (persisted, G-4) |
| Circuit | `circuits/halp-auth.circom` → `circuits/build/*` | — | `halp-auth.wasm`, `halp-auth_final.zkey`, `verification_key.json`. `export-keys.js` copies wasm + zkey + vk to `wallet-sdk/circuits/` and **only the vk** to `verifier-service/circuits/` (byte-identical), with `setup-provenance.json` next to each copy |

Each service also serves a static UI from `public/`. The registry page shows the counts and can check one value. The issuer UI works
except its Approve button, which now gets a 501. The wallet and verifier UIs still call some removed
routes. All of them will be updated with Stage 5/6.

---

## 2. Notation and values

### 2.1 Groups and fields

| Symbol | Meaning |
|---|---|
| `G1`, `G2`, `pair(·,·)` | BLS12-381 groups and pairing. Points are written additively: `a·X + b·Y` |
| `g1`, `g2` | Standard generators |
| `q` | Order of the BLS12-381 groups, 255 bits. It is also the field of the SNARK circuit and of Poseidon. (The code sometimes calls it `r` or `r_BLS`; it is the same number) |
| `ℓ_J` | Prime order of the Jubjub subgroup, 252 bits (≈ 2^251.86). Jubjub is a curve whose points are cheap inside the circuit |
| `h0, h1, … , hL` | BBS+ generators in G1: `h_i` is hash-to-curve of `HALP_BBS_H_i`. `h0` is for blinding, `h1` is for `ms`, `h(i+1)` is for message `i` |
| `G_B, H_B` | Leg C commitment generators in G1, from hash-to-curve |
| `G_J, H_J` | Jubjub commitment generators, from the Zcash GroupHash |
| `L` | Number of signed messages, including `ms` (10 in the test credential) |
| `x ←$ S` | `x` is drawn at random from `S` |
| `‖` | Concatenation of bytes |

`SHA256` is used for all Fiat–Shamir challenges. `Poseidon` is used for all values that the circuit must compute.

### 2.2 How every login value comes from `ms`

**Figure 3. Derivation map.** The left side is the secret; the right side is the other input of each formula.
Red never leaves the wallet. Yellow is fresh random at each login. Green is sent.

```mermaid
flowchart LR
  MS(["ms<br/>master secret"])
  NF["<b>Nf</b> = Poseidon(<br/>ms, domainHash)<br/>same at every login here"]
  P["<b>P</b> = Poseidon(ms,<br/>sessionNonce, domainHash)<br/>new each login"]
  CJ["<b>C_bj</b> = ms·G_J + r·H_J<br/>new each login"]
  PB["<b>P_bls</b> = ms·G_B + τ·H_B<br/>new each login"]
  D["domainHash<br/>= Poseidon(domain)"]
  N["sessionNonce<br/>new each login"]
  RR["r<br/>new each login"]
  T["τ<br/>new each login"]

  MS --> NF
  MS --> P
  MS --> CJ
  MS --> PB
  NF --- D
  P --- D
  P --- N
  CJ --- RR
  PB --- T

  classDef secret fill:#fee2e2,stroke:#b91c1c,color:#1f2937
  classDef rnd fill:#fef9c3,stroke:#a16207,color:#1f2937
  classDef pub fill:#dcfce7,stroke:#15803d,color:#1f2937
  class MS secret
  class RR,T,N rnd
  class NF,P,CJ,PB,D pub
```

`sessionNonce` is random **and** sent; `r` and `τ` are random and stay in the wallet.

### 2.3 Every value: who creates it and where it goes

| Symbol | What it is | Created by | Leaves the wallet? |
|---|---|---|---|
| `ms` | Master secret, uniform in `[0, 2^128)` (`FieldOperations.MS_BITS = 128`; circuit allows ≤129 bits) | Wallet, once per holder (`MasterSecretManager`) | **Never** |
| `s'` | Blinding of the issuance commitment | Wallet, per issuance (`holderCommit`) | Never; kept until `holderUnblind` |
| `(A, e, s)` | BBS+ signature over `[ms, attr_1 … attr_L]` | Issuer produces `(A, e, s'')`; wallet sets `s = s' + s''` | No; only proofs derived from it leave |
| `r` | Blinding of `C_bj` | Wallet, **fresh every login** (Leg C) | Never: not an `AuthPackage` field; kept in the prover's private state and read only by `snarkLegBInputs` (G-6) |
| `C_bj = (Cx, Cy)` | Jubjub Pedersen commitment `ms·G_J + r·H_J` | Wallet, per login | Yes — SNARK public input and part of Leg C |
| `P_bls`, `τ` | Pedersen commitment `ms·G_B + τ·H_B` in G1, and its blinding | Wallet, per login (Leg C) | `P_bls` yes, `τ` never |
| `c`, `ch`, `c_i` | Fiat–Shamir challenges, all computed from the transcript (§5.4) | Wallet and verifier, each for itself | Only `ch` is sent (as a public signal), and the verifier recomputes it |
| `domainHash` | `PoseidonHash.domainHash(domain)` = one Poseidon over the 31-byte chunks of **`canonicalizeDomain(domain)`** (exact host: lowercase, IDNA→punycode, one trailing dot and the port dropped; `wallet-sdk/src/domain.ts`) | Wallet, from the **verifier's origin** (`loginDomain(verifierUrl, challenge)`: https host, refuses a challenge naming another domain). The verifier computes it from its configured **`VERIFIER_DOMAIN`**, never from a request (G-12) | Yes — **public SNARK input 6** and in the FS transcript. `verifyLogin` rejects a mismatch in either (G-11) |
| `sessionNonce` | Random field element per login | Wallet | Yes — SNARK public input; single-use per verifier (defense in depth; the bound challenge is the replay protection, G-5) |
| `P` pseudonym | `Poseidon(ms, sessionNonce, domainHash)` — new every login | Wallet | Yes |
| `Nf` nullifier | `Poseidon(ms, domainHash)` — **same every login to the same domain**, different across domains | Wallet | Yes |
| `challenge`, `challengeId` | Uniform **below q**, the BLS12-381 scalar field (rejection sampling, `sampleChallenge`), plus an id; single-use (`consume` deletes it before any check), 5-min TTL | Verifier (`ChallengeManager.generateChallenge`) | Wallet proves under it: it is in the `HALP_AUTH_V3` transcript and in the SNARK binding value (G-5). The package carries only `challengeId` |
| `purpose` | `login` or `self-revoke` | Wallet, per proof | In the transcript; a proof for one purpose is refused for the other (G-5, G-2) |
| Session token | JWT, HS256 pinned, `iss` = `aud` = VERIFIER_DOMAIN, random `jti`, 15-min `exp`, `sub` = pseudonym; `JWT_SECRET` required, ≥ 32 bytes (G-9) | Verifier (`jwt-manager`) — Stage 6 step 7 | Given to wallet |

### 2.4 What the circuit (Leg B) proves

`circuits/halp-auth.circom`, template `HalpAuth(129)`, 7,288 constraints, compiled with `--prime bls12381` against
the vendored circomlib fork `circuits/vendor/circomlib-bls12381/`.

| Public inputs, in this order | Private inputs |
|---|---|
| `pseudonym` (P), `nullifier` (Nf), `commitmentX`, `commitmentY` (C_bj), `challenge` (ch), `domainHash`, `sessionNonce` | `masterSecret` (ms), `blindingFactor` (r) |

The order is also `PUBLIC_SIGNAL_ORDER` in `wallet-sdk/src/auth-orchestrator.ts`. The statement is:

```
I know (ms, r) such that
  P    = Poseidon(ms, sessionNonce, domainHash)
  Nf   = Poseidon(ms, domainHash)
  C_bj = ms·G_J + r·H_J        on Jubjub
  0 ≤ ms < 2^129               Num2Bits(129): also keeps Leg C sound (§5.8). Never relax it
  0 ≤ r  < 2^252               Num2Bits(252)
```

`challenge`, `domainHash` and `sessionNonce` also get a square constraint each, so they are fixed in the proof.

What the circuit does **not** prove, and who checks it instead:

| Not proved by the circuit | Checked by |
|---|---|
| That `domainHash` is the right website | The verifier compares it with its own domain (§5.5, step 4) |
| That `ms` belongs to a real credential | Legs A and C |
| That `Nf` is not banned | The verifier looks it up (§5.5, step 6) |

A banned holder can therefore still build a valid proof; the verifier refuses it. For the same reason the
verifier must refuse public signals ≥ q (`Nf + q` is the same field element written differently), and must refuse
the login if it gets no clear answer about `Nf`.

---

## 3. One-time setup

**Figure 4. What must exist before the first login.** "Pin" means: store a known-good value and refuse others.

```mermaid
flowchart LR
  S["Groth16 setup<br/>for the circuit"] --> PK["proving key"]
  S --> VK["verification key<br/>+ fingerprint VK_SHA256"]
  M["ms, 128 random bits<br/>made by the wallet"]
  IK["issuer key pair<br/>x, and w = x·g2"]
  VD["VERIFIER_DOMAIN<br/>in the configuration"]
  RK["verifier's Ed25519<br/>key pair"]

  M --> W["<b>Wallet</b><br/>pins VK_SHA256"]
  PK --> W
  VK --> V["<b>Verifier</b><br/>pins VK_SHA256 and w"]
  IK -- "public w" --> V
  VD --> V
  RK -- "private key" --> V
  RK -- "public key<br/>+ domain" --> R["<b>Registry</b>"]

  classDef setup fill:#f1f5f9,stroke:#475569,color:#1f2937
  classDef wallet fill:#ccfbf1,stroke:#0f766e,color:#1f2937
  classDef verifier fill:#dbeafe,stroke:#1d4ed8,color:#1f2937
  classDef registry fill:#fef3c7,stroke:#b45309,color:#1f2937
  class S,PK,VK,IK,VD,RK,M setup
  class W wallet
  class V verifier
  class R registry
```

The setup in short:

1. **Groth16 setup.** It creates the proving key and the verification key. Today this is a **development** key
   made by one party; a real deployment needs a multi-party ceremony (R-3, §8).
2. **Issuer key.** `x ←$ Z_q`, `w = x·g2`. Every verifier stores the issuer keys it trusts. It never accepts a
   key that comes with a request.
3. **Verifier domain.** Fixed in the verifier's configuration, never taken from a request.
4. **Registry key.** The verifier signs its bans with an Ed25519 key. The registry knows which key belongs to
   which domain.
5. **Master secret.** The wallet draws `ms` once: 128 random bits, kept in the OS keychain.

Details:

| Step | Who | What is generated | Where it ends up |
|---|---|---|---|
| Compile circuit + Groth16 setup | Developer: `circuits/build-circuit.sh`, or `cd circuits && npm run build` (compile, then `trusted-setup.js`, then `export-keys.js`; `npm run setup:skip-ptau` reuses an existing ptau) | `.r1cs`, `.wasm`, `_final.zkey`, `verification_key.json`, `setup-provenance.json` (BLS12-381; dev-only ptau 2^15 made by `trusted-setup.js` itself, since the Hermez ptau is BN254-only) | `circuits/build/`; `export-keys.js` copies them to `wallet-sdk/circuits/` (all three) and `verifier-service/circuits/` (vk only). **The current zkey (2026-12-23, BLS12-381) comes from a single-party dev setup, phase 1 and phase 2** (`setup-provenance.json`: `devOnly: true`): whoever ran it could forge proofs. A deployment needs a multi-party phase 1 and phase 2 |
| Pin the verification key (R-3) | `export-keys.js`, after `verifyBuild` passes: the zkey and vk belong together, δ1/δ2 are well-formed (PQ plan 1b), and `snarkjs.zKey.verifyFromR1cs` accepts the zkey for this r1cs and ptau. If any check fails, nothing is copied | `VK_SHA256` = SHA-256 of the vk's canonical JSON, written to `verification_key.sha256` next to every copy; current value `9deeab841a67a1885759f2985dc4923bb6229b2e9d425b54e5488bc9a0abe56e` (the dev key of 2026-12-23; `68512d2fbc7f…` was the circuit with the ban tree; the BN254 key was `8ae640daebede663b4e082a10e59bd1b01c417bae4f5d92d96a488520f5ff3c3`) | publish it; set `VK_SHA256` on every verifier (it refuses to start otherwise) and give it to provers, who prove only through `openPinnedProver`: the pin (`assertZkeyPinned`), `assertZkeyWellFormed`, and a self-check of every proof under the pinned vk (G-15), so their privacy does not depend on who ran the setup. A new setup = a new pin |
| Jubjub generators | Zcash GroupHash of "G" and "H" (personalization `HALP_PC_`), recomputed at load | `G_J`, `H_J` | `jubjub-noble.ts` and the circuit's `BASE_G` / `BASE_H` (must match; `test/jubjub-noble.test.ts`, `test/circuit-bounds.test.mjs`) |
| Issuer DID | issuer `did-manager` + `key-manager` | `did:local:…` + key | in memory |
| Issuer BBS+ keys | `BlindIssuance.issuerKeyGen()` | BLS12-381 `sk`, `pk ∈ G2` | to be held by the issuer service (Stage 5); verifiers must **pin** `pk` |
| Registry ban lists | `registry-service` boot (`DomainRegistry.open`) | one set per domain, rebuilt by replaying the audit log (refuse to start on a broken chain, a malformed record, or a log written by the tree design) | `HALP_DATA_DIR/registry-audit.jsonl` |
| Verifier ↔ registry key | `generateRegistryKeyPair()` (wallet-sdk) | Ed25519 seed + public key | seed → verifier `VERIFIER_REGISTRY_KEY`; public key → registry `REGISTRY_VERIFIERS` for the verifier's domain |
| Holder master secret | wallet, first use | `ms` | OS keychain: AES-256-GCM under a random 32-byte KEK stored in the keychain, AAD = DID + metadata; v1 (constant-key) blobs re-wrapped on read; passphrase export with scrypt (G-3). Metadata = `{msBits, createdAt, version}`. Since PQ plan 1c (2026-12-09), no G1 "base pseudonym" is derived or stored. Old blobs that hold one still load; the field is ignored and dropped on re-wrap, import and export |

---

## 4. Issuance — the issuer signs a secret it cannot see

Code: `wallet-sdk/src/blind-issuance.ts` and `bbs-noble.ts`. Tests: `wallet-sdk/test/blind-issuance.test.ts`,
`wallet-sdk/e2e-halp.mjs`.

### 4.1 Flow

**Figure 5. Blind issuance.** It takes one message in each direction.

```mermaid
sequenceDiagram
  autonumber
  participant W as Wallet
  participant I as Issuer
  Note over W: has ms
  W->>W: hide ms in a commitment C, using random s'
  W->>W: make a proof that it knows what is inside C
  W->>I: C, proof, attributes (readable)
  I->>I: check the person's attributes
  I->>I: check the proof
  I->>I: sign C together with the attributes
  I-->>W: partial signature (A, e, s'')
  W->>W: s = s' + s''
  W->>W: check the full signature, then store (A, e, s)
  Note over W,I: The issuer knows the attributes but not ms
```

### 4.2 Step by step

The signed messages are `m_0, m_1, …, m_(L−1)`. Message `m_0` is `ms`. The others are the attributes:
`m_i = SHA256("HALP_BBS_MSG_V1" ‖ attribute bytes) mod q`.

**Wallet, step 1: commit** (`holderCommit`)

```
s'     ←$ Z_q
C      =  s'·h0 + ms·h1                         hides ms perfectly
k0, k1 ←$ Z_q
T      =  k0·h0 + k1·h1
c      =  SHA256("HALP_BBS_BLINDCOMMIT_V1" ‖ C ‖ T) mod q
z0     =  k0 + c·s'        z1 = k1 + c·ms       (mod q)
send  {C, T, z0, z1} and the attributes
```

**Issuer, step 2: check and sign** (`issuerBlindSign`)

```
check   z0·h0 + z1·h1  =  T + c·C               the wallet knows s' and ms
e, s'' ←$ Z_q
A       =  1/(x + e) · ( g1 + C + s''·h0 + m_1·h2 + … + m_(L−1)·hL )
send  {A, e, s''}
```

**Wallet, step 3: finish** (`holderUnblind`)

```
s  =  s' + s''  (mod q)
B  =  g1 + s·h0 + ms·h1 + m_1·h2 + … + m_(L−1)·hL
check   pair(A, w + e·g2)  =  pair(B, g2)
store   the credential  (A, e, s)
```

It works because `C` already contains `s'·h0 + ms·h1`. So the issuer signed exactly `B`, without seeing `ms`.

### 4.3 What crosses the network

| Direction | Payload | Does the issuer learn `ms`? |
|---|---|---|
| Wallet → issuer | `C`, proof `(T, z0, z1)`, attributes | No: `C` hides it and the proof is zero-knowledge |
| Issuer → wallet | `(A, e, s'')`, issuer public key | — |

Notes:

- **Message order** must be the same for issuer, wallet and verifier: `@context`, `id`, `type`, `issuer`,
  `validFrom`, `validUntil` (if present), the subject's `id`, then one message per claim as `key:value`
  (`credentialToMessages` in `bbs-proof-utils.ts`).
- There is **no Jubjub commitment at issuance**. It appears only at login, with new randomness each time.
- **One live credential per person** is an issuer rule, not cryptography (R-2, §8). After a revocation there is a
  waiting time (30 days by default). A new credential has a new `ms`, and therefore new IDs.
- **Over HTTP today:** the request queue (`/credentials/request`, `/pending`, `/reject`, `/request-status/:id`)
  runs; `/credentials/approve` answers 501 (§10).

---

## 5. Login — three proofs, one challenge

Code: `wallet-sdk/src/auth-orchestrator.ts` (Legs A and C, the shared challenge), `circuits/halp-auth.circom`
(Leg B), `verifier-service/src/services/auth-checks.ts` (verifier). The complete run is `wallet-sdk/e2e-halp.mjs`.

### 5.1 The three legs and how they are tied together

| Leg | Curve | Code | Proves | Size |
|---|---|---|---|---|
| **A** — credential | BLS12-381 G1 | `bbs-noble.ts`: `proveHiddenCommit`, `proveHiddenFinish`, `verifyHidden` | The wallet holds an issuer signature `(A, e, s)` on `[ms, attributes]`. It shows chosen attributes and **never** `ms` | 656 B with 9 hidden messages; in general 368 + 32 per hidden message |
| **B** — identity | BLS12-381 (Groth16) | `halp-auth.circom`, `snarkjs` | The statement of §2.4 | 1,617 B as JSON (proof + 7 public signals) |
| **C** — link | BLS12-381 G1 and Jubjub | `crossgroup-bounded.ts` | The `ms` in Leg A equals the `ms` inside `C_bj` | 1,568 B |

Sizes: `scratch/bench-nym-option-a-2026-12-23/halp-one-core/bench-results.json`.

**Figure 6. Why the three proofs cannot be mixed.** Each box can only be proved with its own `ms`. The two links
force all of them to be the same `ms`.

```mermaid
flowchart LR
  A["<b>Leg A</b><br/>ms inside the<br/>signed credential"]
  C["<b>Leg C</b><br/>ms inside P_bls<br/>= ms inside C_bj"]
  B["<b>Leg B</b><br/>ms inside C_bj<br/>gives Nf and P"]
  A == "link 1<br/>same response ŝ_ms" ==> C
  C == "link 2<br/>same commitment C_bj" ==> B
  B --> R(["So Nf and P come from<br/>the credential's own ms"])

  classDef a fill:#e0e7ff,stroke:#4338ca,color:#1f2937
  classDef b fill:#ffedd5,stroke:#c2410c,color:#1f2937
  classDef c fill:#dcfce7,stroke:#15803d,color:#1f2937
  classDef out fill:#f1f5f9,stroke:#475569,color:#1f2937
  class A a
  class B b
  class C c
  class R out
```

**Why is Leg C needed?** Leg A works in the group G1, and Leg B opens a Jubjub commitment inside the circuit. They
are different groups with different orders, so the same `ms` cannot simply be compared. Leg C proves that the two
commitments `P_bls` (G1) and `C_bj` (Jubjub) hide the same number.

### 5.2 Login at a glance

**Figure 7. One login, in seven steps.** The details of each step are in §5.3 – §5.5.

```mermaid
sequenceDiagram
  participant W as Wallet
  participant V as Verifier (website)
  participant R as Registry

  rect rgba(29, 78, 216, 0.10)
  Note over W,V: Step 1 · Challenge
  W->>V: I want to log in
  V-->>W: challengeId, challenge, domain
  W->>W: is it the site I opened?
  end

  rect rgba(15, 118, 110, 0.12)
  Note over W: The wallet proves (§5.4)
  W->>W: compute Nf and P
  W->>W: make Legs A and C, then Leg B
  W->>V: challengeId, package (A, C, public values), Groth16 proof, public signals
  end

  rect rgba(29, 78, 216, 0.10)
  Note over V,R: The verifier checks (§5.5)
  V->>V: Step 2 · use up the challenge
  V->>V: Step 3 · read the package strictly
  V->>V: Step 4 · values match, Legs A and C
  V->>V: Step 5 · Leg B (Groth16)
  V->>R: Step 6 · is Nf banned for this domain?
  R-->>V: used = true / false
  V-->>W: Step 7 · session token
  end
```

Step 7 and the HTTP route around these steps are not connected yet (§0). Steps 1–6 are implemented and tested.

### 5.3 Step 1 — challenge

`POST /auth/challenge`, code `challenge-manager.ts` and `wallet-sdk/src/domain.ts`.

**Verifier:**

```
challenge   ←$ Z_q                              uniform, by rejection sampling
challengeId =  new random id
store {challengeId, challenge, domain = VERIFIER_DOMAIN, expires in 5 minutes}
send  {challengeId, challenge, domain, circuitId, expiresAt}
```

**Wallet, before proving anything** (`loginDomain`):

```
own = the host of the HTTPS address the wallet is connected to
if the domain in the challenge ≠ own:  stop, no proof
domainHash = Poseidon(own, split into 31-byte pieces)
```

This check matters. Without it, `evil.example` could send a challenge that names `bank.example` and receive the
person's bank ID (G-12). Domains are first written in one standard form, so `BANK.example` and `bank.example.`
give the same ID.

### 5.4 The wallet makes the proof

**Figure 8. What the wallet computes, in order.** It first fixes all random commitments, then hashes everything
once, and only then answers.

```mermaid
flowchart TB
  S1["<b>1 · Public values</b><br/>sessionNonce ←$ Z_q<br/>P and Nf from ms"]
  S2["<b>2 · Commit, Leg A</b><br/>A', Ā, d, C1, C2"]
  S3["<b>3 · Commit, Leg C</b><br/>P_bls, C_bj, T_link, 8 pairs (T_bls,i , T_bj,i)"]
  S4["<b>4 · Transcript</b><br/>challenge, domain, issuer key, shown attributes,<br/>all commitments, P, Nf, sessionNonce"]
  C1["c = SHA256(transcript) mod ℓ_J"]
  C2["ch = SHA256(tag ‖ transcript) mod q"]
  S5["<b>5 · Respond</b><br/>Legs A and C answer c"]
  S6["<b>6 · Leg B</b><br/>Groth16 proof with public input ch"]
  S7["<b>7 · Self-check</b><br/>verify the own Groth16 proof"]
  S8(["send the package"])

  S1 --> S2 --> S3 --> S4
  S4 --> C1 --> S5 --> S8
  S4 --> C2 --> S6 --> S7 --> S8

  classDef step fill:#ccfbf1,stroke:#0f766e,color:#1f2937
  classDef hash fill:#fef9c3,stroke:#a16207,color:#1f2937
  classDef legb fill:#ffedd5,stroke:#c2410c,color:#1f2937
  class S1,S2,S3,S5,S8 step
  class S4,C1,C2 hash
  class S6,S7 legb
```

**1 · Public values**

```
sessionNonce ←$ Z_q
P  = Poseidon(ms, sessionNonce, domainHash)
Nf = Poseidon(ms, domainHash)
```

**2 · Leg A, commit** (`proveHiddenCommit`). `B = g1 + s·h0 + ms·h1 + Σ m_i·h(i+1)` as in §4.2. `H` is the set of hidden
messages (always contains 0, which is `ms`); `D` is the set of shown ones.

```
r1 ←$ Z_q \ {0},  r2 ←$ Z_q,  r3 = 1/r1
A'  = r1·A                                     the signature, randomized
Ā   = r1·B − e·A'                              (equals x·A')
d   = r1·B − r2·h0
s̃   = s − r2·r3

random nonces  n_e, n_2, n_3, n_s, and ρ_i for every i in H     (ρ_0 = ρ_ms belongs to ms)
C1  = −n_e·A' + n_2·h0
C2  = n_3·d − n_s·h0 − Σ_{i in H} ρ_i·h(i+1)
```

**3 · Leg C, commit** (`proveCommit`). Parameters: `t = 128`, `λc = 16`, `λs = 106`, 8 repetitions.

```
r ←$ Z_ℓJ,  τ ←$ Z_q
C_bj  = ms·G_J + r·H_J                         also a public input of Leg B
P_bls = ms·G_B + τ·H_B
ρ_t ←$ Z_q
T_link = ρ_ms·G_B + ρ_t·H_B                    uses the SAME nonce ρ_ms as Leg A

for i = 0 … 7:
  k_i ←$ [0, 2^250),  u_i ←$ Z_ℓJ,  v_i ←$ Z_q
  T_bj,i  = k_i·G_J + u_i·H_J
  T_bls,i = k_i·G_B + v_i·H_B
```

**4 · Transcript and the two challenges** (`authTranscript`). The transcript contains, in this order:

| # | Field | Stops |
|---|---|---|
| 1 | `"HALP_AUTH_V3"` | mixing protocol versions |
| 2 | purpose: `HALP_LOGIN` or `HALP_SELF_REVOKE` | using a login proof to ban, or the reverse |
| 3 | `challengeId` and `challenge` | replaying an old login |
| 4 | issuer public key `w` | swapping the issuer |
| 5 | `domainHash` | using a proof at another website |
| 6 | shown attributes: index and value | changing a shown attribute |
| 7 | Leg A: `A', Ā, d, C1, C2` | mixing in another Leg A |
| 8 | Leg C: tag `"HALP_CROSSGROUP_V3"`, parameters, `P_bls, C_bj, T_link`, all `T_bls,i, T_bj,i` | mixing in another Leg C |
| 9 | `P`, `Nf`, `sessionNonce` | changing the IDs |

Every field has a fixed length or a length prefix, so two different logins cannot give the same bytes.

```
c   = SHA256(transcript) mod ℓ_J                              answered by Legs A and C
ch  = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q         public input `challenge` of Leg B
c_i = SHA256("HALP_CG_V2" ‖ c ‖ parameters ‖ i) mod 2^16      one per Leg C repetition
```

**5 · Respond** (`proveHiddenFinish`, `proveFinish`)

```
Leg A (mod q):   ê  = n_e + c·e        r̂2 = n_2 + c·r2      r̂3 = n_3 + c·r3
                 ŝ  = n_s + c·s̃        m̂_i = ρ_i + c·m_i    for every i in H
                 ŝ_ms = m̂_0 = ρ_ms + c·ms

Leg C, link 1:   z_t   = ρ_t + c·τ     (mod q)
Leg C, i = 0…7:  z_i   = k_i + c_i·ms  a normal integer, NOT reduced
                 z_u,i = u_i + c_i·r   (mod ℓ_J)
                 z_v,i = v_i + c_i·τ   (mod q)
```

`z_i` is the key trick. `ms` is only 128 bits, so `z_i < 2^251` is smaller than both group orders. It is therefore
the same integer in both groups, and one answer serves both.

After answering, the random nonces are deleted. Answering two challenges with the same nonces would reveal `ms`, so
the code refuses to do it (G-10).

**6 · Leg B.** Groth16 proof for the statement of §2.4, with public signals
`[P, Nf, C_bj.x, C_bj.y, ch, domainHash, sessionNonce]` and private inputs `ms, r`.

**7 · Self-check** (`openPinnedProver`). The wallet verifies its own Groth16 proof with the pinned key before it
sends anything. This stops a manipulated proving key from hiding a tracking tag in the proof (G-15).

**The message to the verifier:**

```
{
  challengeId,
  package: {                                   built by toWire(): a fixed list of public fields
    v: 1, challengeId, purpose,
    legA: { A', Ā, d, C1, C2, ê, r̂2, r̂3, ŝ, m̂_i (hidden), revealedIdx, L },
    legC: 1,568 bytes, as hex,
    commitmentX, commitmentY,                  = C_bj
    pseudonym, nullifier, domainHash, sessionNonce,
    revealedScalars
  },
  proof,                                       Groth16
  publicSignals                                7 numbers, each < q
}
```

`revealedScalars` holds the shown attributes as numbers `m_i`, not as readable text (§10, item 6).

`ms`, `r`, `τ` and all nonces are **not** in it. `r` must never be sent: with it anyone can compute
`C_bj − r·H_J = ms·G_J`, which is the same at every site (G-6).

### 5.5 The verifier checks the proof

`verifyLoginRequest()` in `auth-checks.ts` runs steps 2–6. Any failure stops the login.

**Figure 9. The verifier's decisions.** The cheap checks and the single-use challenge come first.

```mermaid
flowchart LR
  IN(["request"]) --> Q2["<b>Step 2</b><br/>challenge known<br/>and not expired?<br/>Delete it at once"]
  Q2 -- "ok" --> Q3["<b>Step 3</b><br/>package well formed?<br/>right challengeId, purpose?<br/>sessionNonce new?"]
  Q3 -- "ok" --> Q4["<b>Step 4</b><br/>domain is mine?<br/>all values match?<br/>Legs A and C valid?"]
  Q2 -- "fail" --> X2["401"]
  Q3 -- "fail" --> X3["400 or 401"]
  Q4 -- "fail" --> X4["401"]

  classDef q fill:#dbeafe,stroke:#1d4ed8,color:#1f2937
  classDef bad fill:#fee2e2,stroke:#b91c1c,color:#1f2937
  classDef good fill:#dcfce7,stroke:#15803d,color:#1f2937
  class Q2,Q3,Q4 q
  class X2,X3,X4 bad
  class IN good
```

```mermaid
flowchart LR
  F4(["after step 4"]) --> Q5["<b>Step 5</b><br/>Groth16 proof<br/>valid?"]
  Q5 -- "ok" --> Q6["<b>Step 6</b><br/>Nf in my<br/>ban list?"]
  Q6 -- "no" --> OK(["<b>Step 7</b><br/>accept<br/>account = Nf"])
  Q5 -- "fail" --> X5["401"]
  Q6 -- "yes" --> X7["403 revoked"]
  Q6 -- "no clear answer" --> X6["503"]

  classDef q fill:#dbeafe,stroke:#1d4ed8,color:#1f2937
  classDef bad fill:#fee2e2,stroke:#b91c1c,color:#1f2937
  classDef good fill:#dcfce7,stroke:#15803d,color:#1f2937
  class Q5,Q6 q
  class X5,X6,X7 bad
  class F4,OK good
```

**Step 2 · Use up the challenge.** Find the stored record by `challengeId` and delete it **before** any other work, so
one challenge can never be used twice. Check that the record is for this verifier's domain.

**Step 3 · Read the package strictly** (`parseAuthPackage`). Exactly the expected fields, all numbers in range, all
points valid. The package must name this `challengeId` and the expected purpose. The `sessionNonce` must not have been
used in the last 10 minutes (an extra safety net).

**Step 4 · Compare values, then check Legs A and C** (`verifyLogin`). The verifier uses its **own** challenge
record, its **own** domain and its **own** list of issuer keys.

```
every public signal < q
domainHash in the package  = domainHash in the public signals  = Poseidon(my domain)
P, Nf, sessionNonce        : public signals = package
C_bj                       : public signals = Leg C
recompute the transcript → c, ch, c_i
ch                         = the `challenge` public signal

Leg A   A' ≠ 0
        pair(A', w) = pair(Ā, g2)                                       signed by this issuer
        −ê·A' + r̂2·h0  =  C1 + c·(Ā − d)
        r̂3·d − ŝ·h0 − Σ_{i in H} m̂_i·h(i+1)  =  C2 + c·(g1 + Σ_{i in D} m_i·h(i+1))

Leg C   for i = 0 … 7:
          0 ≤ z_i < 2^251
          z_i·G_J + z_u,i·H_J  =  T_bj,i  + c_i·C_bj                    Jubjub
          z_i·G_B + z_v,i·H_B  =  T_bls,i + c_i·P_bls                   BLS12-381
        ŝ_ms·G_B + z_t·H_B     =  T_link + c·P_bls                      link 1 to Leg A
```

**Step 5 · Leg B.** `groth16.verify` with the pinned verification key and the seven public signals.

**Step 6 · Ban list.** Ask the registry `POST /nullifiers/check {nullifier, domainHash}`. `Nf` is taken from the
**verified** public signals. The answer must be exactly `true` or `false`. If the registry is down, slow (over 2 s) or
unclear, the login is refused with 503.

**Step 7 · Session (not connected yet).** Record the session and return a signed token (JWT, 15 minutes).

### 5.6 What the verifier sees, and what can be linked

| Item | Same at the next login? | Can link logins? |
|---|---|---|
| Leg A proof | No, new randomness each time | No |
| Leg C proof, `C_bj`, `P_bls` | No, new `r` and `τ` each time | No |
| Groth16 proof | No, new randomness each time | No |
| `P`, `sessionNonce`, `challengeId` | No | No |
| **`Nf`** | **Yes, at the same website** | **Within one website only.** This is intended: it is the account and the ban key |
| Shown attributes | Yes | As much as their values do. A shown name links; a shown country hardly does |

### 5.7 Attack → the check that stops it

Each line has a test. "e2e" means a rejection case in `wallet-sdk/e2e-halp.mjs`.

| Attack | Stopped by | Test |
|---|---|---|
| Use someone else's credential proof with my own ID | Links 1 and 2, one transcript | e2e `spliceLegA`, `spliceLegC`, `foreignCbjRejected` |
| Combine a proof with another session's public signals | Step 4 comparison | e2e `foreignPublicSignalsRejected` |
| Replay an old login | Single-use challenge inside `c` and `ch` | e2e `replayUnderNewChallengeRejected`; `challenge-binding` |
| Pick a false domain to get a new ID (escape a ban) | `domainHash` is public and compared | e2e `forgedDomainSnarkRejected`, `forgedDomainTranscriptRejected`; `domainhash-forgery` |
| One site asks for another site's ID | The wallet uses the host it is connected to | `domain-origin` |
| Send `Nf + q` instead of `Nf` | Every signal must be < q | e2e `nullifierPlusQRejected` |
| Use a login proof to ban, or the reverse | Purpose in the transcript | e2e `purposeMismatchRejected` |
| Bring a credential from an unknown issuer | Pinned issuer keys | e2e `wrongIssuerKeyRejected` |
| Use an `ms` that is too large, to get more IDs from one commitment | `Num2Bits(129)` in the circuit | e2e `circuitRejectsAliasedMs`; `circuit-bounds` |
| Swap the proving or verification key | Pinned `VK_SHA256` | e2e `unpinnedKeysRefused`, `malformedZkeyRefused`; `vk-pin` |
| Hide a tracking tag in the proving key | Self-check of every proof | e2e `taggingZkeyRefused`; `zkey-query-tamper` |
| Log in although banned | Step 6 | `ban-check` |

### 5.8 Security notes

**Nonce sharing (audited 2026-12-07).** A nonce is shared only between equations that answer the **same** challenge:

| Shared nonce | Equations | Challenge | Shared response |
|---|---|---|---|
| `ρ_ms` | Leg A (`C2`) and Leg C link 1 (`T_link`, on `P_bls`) | `c` | `ŝ_ms` (mod q) |
| `k_i` | BLS12-381 half (`T_bls,i`) and Jubjub half (`T_bj,i`) of repetition `i` | `c_i` | `z_i` (an integer, not reduced) |

Every other nonce is used exactly once. `k_i` is uniform on `[0, 2^250)` and independent of everything else, so no
public difference such as `ŝ_ms − z_i` or `z_i − z_j` reveals `ms`. The prover never has to restart:
`z_i < 2^250 + 2^144 < 2^251`, which is the verifier's bound. `wallet-sdk/test/nonce-reuse-extraction.test.ts` runs 50
logins, tries every relation between challenges and must recover nothing. Its positive controls reuse a nonce on purpose
and must recover `ms`.

**Leg C needs the circuit's range check** (audit of 2026-11-24, G-7).

* Leg C on its own is **not** sound at the claimed level: a prover can make `verifyCrossGroup` accept two different
  integers with probability ≈ 2^-8. The **whole system** is sound because the circuit's `Num2Bits(129)` on
  `masterSecret` is the range proof that this technique needs. Never relax it; `test/circuit-bounds.test.mjs` pins it.
* So `verifyAuth` refuses to run Leg C without the SNARK's public commitment (`Cbj-snark-missing`).
* The condition is `2^251 + 2^(129+16) < ℓ_J`. Then two accepted answers to one repetition give
  `z − z' = (c_i − c_i')·ms` as integers, not only modulo a group order. All 8 repetitions together give a soundness
  error of 2^-128 (plus the usual Fiat–Shamir loss).
* `test/legc-rational-witness.test.mjs` shows that the forgery passes `verifyCrossGroup` alone, and that the circuit
  rejects it.
* `λs = 106` is the largest value that fits: `maxLambdaS = 250 − t − λc`. On the old Baby JubJub curve it was 105,
  and before 2026-12-09 it was 88.

**The proving key cannot break privacy**, no matter who ran the Groth16 setup, if the wallet proves only through
`openPinnedProver`. It checks:

* once: the key matches `VK_SHA256`, and δ1 and δ2 are well formed (`assertZkeyWellFormed`; the pin does not cover δ1);
* for every proof: `groth16.verify` with the pinned key. A proof that fails is never returned (G-15). Without this, a
  manipulated key could put the tag `e(E, δ2)^ms` into every proof, which is the same at every website.

**The Jubjub generators have no hidden relation.** `G_J` and `H_J` are Zcash GroupHash outputs (personalization
`HALP_PC_`), recomputed at load and pinned by `test/jubjub-noble.test.ts`.

### 5.9 What a quantum computer could and could not do

Full wording and conditions: [docs/pq-claim.md](docs/pq-claim.md). This is the text the paper should follow.

**Figure 10. Recorded today, attacked later.**

```mermaid
flowchart LR
  REC(["recorded logins"]) --> QC["later:<br/>quantum computer"]
  QC --> A1["Leg A, Leg C, C_bj, P_bls,<br/>Groth16 proof"]
  QC --> A2["Nf and P<br/>(Poseidon hashes)"]
  A1 --> R1["contain no usable<br/>information about ms"]
  A2 --> R2["must search for ms:<br/>about 2^64 steps for<br/>one chosen person"]

  classDef grey fill:#f1f5f9,stroke:#475569,color:#1f2937
  classDef good fill:#dcfce7,stroke:#15803d,color:#1f2937
  classDef mid fill:#fef9c3,stroke:#a16207,color:#1f2937
  class REC,QC,A1,A2 grey
  class R1 good
  class R2 mid
```

| Login value | How it hides `ms` | Against a quantum computer |
|---|---|---|
| Leg A proof | Zero-knowledge, fresh randomness | Hidden, even with unlimited computing power |
| `C_bj`, `P_bls` | Pedersen commitments | Hidden, even with unlimited computing power |
| Leg C responses `z_i` | Masked by a random number 2^106 times larger | Hidden, up to a negligible leak (about 2^-103 per login) |
| Groth16 proof | Zero-knowledge, if the key is well formed and the proof verifies | Hidden, even with unlimited computing power |
| `Nf`, `P` | Poseidon hash of `ms` | Computational: search over the 128-bit `ms`, see below |

**How to state the cost of the search.** For **one chosen** person it is about 2^64 Poseidon evaluations (Grover's
algorithm). To find **any one** of T people at the same website it is about √(2^128 / T); for T = 2^30 that is about
2^49. Do not write "2^64 for every holder at once". "Hidden, even with unlimited computing power" is true up to a
negligible statistical error (about 2^-128 from drawing random numbers).

| Property | Against quantum computers? |
|---|---|
| Two websites cannot link a person | **Yes, computationally**, for any number of websites. It assumes that Poseidon is a safe hash against quantum computers; there is no published analysis of that |
| Nobody can forge a login or a credential | **No.** A large quantum computer breaks BBS+, Groth16 and the commitments |
| Bans hold | **No** against such a forger. They hold at login time against today's attackers |

Forgery needs a quantum computer **at login time**, so the system can change its algorithms before then. Linking
attacks work on old records, which cannot be changed afterwards. That is the reason to protect privacy first.

### 5.10 Cost of one login

Medians of 15 runs on one core of an i5-1235U, JavaScript and WebAssembly
(`scratch/bench-nym-option-a-2026-12-23/halp-one-core/bench-results.json`):

| Step | Time |
|---|---|
| Wallet: Legs A and C | 110 ms |
| Wallet: circuit witness | 67 ms |
| Wallet: Groth16 proof | 1,620 ms |
| Wallet: self-check | 12 ms |
| **Wallet, total** | **1.81 s** (0.54 s with 12 threads) |
| Verifier: Legs A and C | 102 ms |
| Verifier: Groth16 | 12.5 ms |
| **Verifier, total** | **116 ms** |
| Issuance, both sides (once per credential) | 122 ms |

Login size: 3,841 B with the Groth16 part as JSON, 2,640 B in binary. Network time and the registry request are not
included. None of these numbers depends on how many websites the person uses.

---

## 6. Revocation — banning an account

A ban is an entry `Nf` in the ban list of **one** website. It does not affect the person at other websites.

### 6.1 Who can ban

| Trigger | Route | How it finds `Nf` | Works today? |
|---|---|---|---|
| Admin, by `nullifier` | `POST /admin/revoke` with `x-admin-key` (≥ 32 bytes, constant-time compare) | Given directly | Yes |
| Holder bans own account (stolen wallet) | `POST /admin/self-revoke` | From a fresh, verified proof with purpose `self-revoke` | Yes |
| Admin, by `pseudonym` | `POST /admin/revoke` | Session table `P → Nf` | No: only the login route fills the table |
| Automatic (IDS): more than 50 requests per minute | internal | Session table `P → Nf` | No: same reason |

Five failed proofs, or three requests with a used or unknown challenge, from one IP address block that **address** until the verifier restarts. They do
not ban an `Nf`.

### 6.2 Flow

**Figure 11. A ban, and what happens at the next login.**

```mermaid
sequenceDiagram
  participant A as Admin / holder
  participant V as Verifier
  participant R as Registry
  participant W as Banned wallet

  rect rgba(180, 83, 9, 0.12)
  Note over A,R: Ban
  A->>V: ban this account
  V->>V: allowed? find Nf
  V->>V: sign (domainHash, Nf, time, nonce, reason)
  V->>R: signed ban
  R->>R: right key for this domain?<br/>signature valid, new and recent?
  R->>R: write to the audit log,<br/>then to the ban list
  R-->>V: done
  V-->>A: success (only if the registry wrote it)
  end

  rect rgba(185, 28, 28, 0.10)
  Note over W,R: Next login
  W->>V: a valid proof, with the same Nf
  V->>V: steps 2 to 5 pass
  V->>R: is Nf banned?
  R-->>V: used = true
  V-->>W: 403 revoked
  end
```

### 6.3 Details

**The signed ban** (Ed25519, `wallet-sdk/src/registry-auth.ts`):

```
"HALP_REGISTRY_WRITE_V1" ⏎ domainHash ⏎ Nf ⏎ time ⏎ nonce ⏎ reason
```

**The registry checks** (`registry-service/src/services/domain-registry.ts`):

| Check | If it fails |
|---|---|
| A key is configured for this `domainHash` | 403 |
| Time within ±60 s, signature valid, nonce not used before | 401 |
| `Nf` is a number in (0, q); it is stored in one standard spelling (64 lowercase hex digits) | 400 |
| Not already banned | 409 (the verifier counts this as success) |

- **Audit log.** Each ban is written to disk before it counts. Every record contains the hash of the record before it.
  At start the registry replays the log and refuses to start if the chain is broken.
- **When a ban takes effect.** At the next check, also for challenges that were already issued. Other users notice
  nothing: no proof, key or credential has to be updated.
- **Normal logins add nothing** to the list.
- **If the registry cannot write**, the verifier answers 502 and does not claim success.

### 6.4 Limits to state in the paper

- **A new credential escapes the ban**, because it has a new `ms`. Only the issuer's one-credential rule and the
  waiting time slow this down (R-2, §8).
- **The registry sees every login** as `(Nf, domainHash, time)`. If all websites share one registry, it can compare
  login times.
- **Only the website can ban.** There is no ban across all websites: a value that is the same everywhere would itself
  link people. The issuer cannot revoke or expire a credential yet.

---

## 7. Module map

| Concern | Module | Notes |
|---|---|---|
| BBS+ (Leg A, blind signing) | `wallet-sdk/src/bbs-noble.ts` | hand-rolled on `@noble/curves` |
| Issuance protocol | `wallet-sdk/src/blind-issuance.ts` | |
| Leg C | `wallet-sdk/src/crossgroup-bounded.ts` | `crossgroup-eq-bits.ts` is the paper's baseline only (`LEGC=bits`) |
| Legs A + C orchestration | `wallet-sdk/src/auth-orchestrator.ts` | |
| CFRG drafts (**not used by the HALP login**) | `wallet-sdk/src/bbs-cfrg.ts` (BBS -15), `bbs-cfrg-blind.ts` (Blind BBS -05), `bbs-pseudonym.ts` (per-verifier pseudonyms -05) | the baseline of `bench-nym.mjs`, and the base for moving Leg A to the standard (§10). Not exported from `index.ts` |
| Jubjub | `wallet-sdk/src/jubjub-noble.ts` (replaced `babyjub-noble.ts` on 2026-12-17) | |
| VC → BBS+ messages | `wallet-sdk/src/bbs-proof-utils.ts` (`credentialToMessages`) | |
| Poseidon / nullifier / domain | `wallet-sdk/src/poseidon-hash.ts`, `nullifier-manager.ts`, `domain.ts` | `domainHash(domain)` is the one domain hash (not `hashString`, which leaves domains of 31 bytes or less unhashed) |
| Master secret | `wallet-sdk/src/master-secret-manager.ts` | keychain KEK, AAD, v1 migration, scrypt export/import, injectable `KeyStore` (G-3) |
| Wire format | `wallet-sdk/src/auth-orchestrator.ts` (`toWire`, `parseAuthPackage`) | explicit field list; strict parser (G-6) |
| Groth16 verify (Leg B) | `verifier-service/src/services/snark-verifier.ts` | fails closed without a vk; vk path fixed (G-13) |
| Circuit library | `circuits/vendor/circomlib-bls12381/` | circomlib 2.0.5 fork for BLS12-381: Poseidon over q, 255-bit `Num2Bits_strict` / `AliasCheck`, `CompConstant` over q, Jubjub `BabyAdd` / `BabyCheck`; `circomlib-2.0.5.diff` is the whole change |
| Setup, export, key checks | `circuits/scripts/trusted-setup.js`, `circuits/scripts/export-keys.js`, `wallet-sdk/src/vk-pin.ts` | dev-only setup labelled DEV-ONLY with `setup-provenance.json`; `verifyBuild` before any copy; `assertZkeyPinned`, `assertZkeyWellFormed`; `openPinnedProver`, the only prover a wallet may use (G-15). Keys that are not BLS12-381 are refused |
| Login checks | `wallet-sdk/src/auth-orchestrator.ts` (`verifyLogin`, `validateLoginContext`, `snarkChallenge`, `fiatShamirChallenge`, `PUBLIC_SIGNAL_ORDER`); `verifier-service/src/services/auth-checks.ts` | auth-checks: **`verifyLoginRequest`** (steps 2–6), `loadTrustedIssuers`, `expectedDomainHash()`, shared nonce guard, fail-closed ban lookup (`registryBanCheck`) |
| Verifier config / secrets | `verifier-service/src/services/{verifier-domain,secrets}.ts` | `VERIFIER_DOMAIN`, `JWT_SECRET`, `ADMIN_API_KEY` (required, dev fallbacks random) |
| Session tokens | `verifier-service/src/services/jwt-manager.ts` | HS256 pinned, iss/aud, jti, 15-min exp (G-9) |
| Challenges | `verifier-service/src/services/challenge-manager.ts` | `sampleChallenge` (< q), `consume` (G-5) |
| Revocation registry | `registry-service/src/services/domain-registry.ts` | per-domain ban sets, signed writes, audit log, boot replay (G-1b, G-4) |
| Sessions, abuse detection | `verifier-service/src/services/{session-tracker,intrusion-detection,revocation-manager}.ts` | table `P → Nf` (24 h), rate limits, bans (§6) |
| Registry write auth | `wallet-sdk/src/registry-auth.ts`; verifier `services/registry-key.ts` | Ed25519 sign / verify, `canonicalNullifier` (shared) |
| Persistence | `wallet-sdk/src/storage.ts`; verifier `services/stores.ts`; wallet-service `src/credential-store.ts` | `JsonlLog`, `ChainedLog`, `openLog(HALP_DATA_DIR)` |
| Issuance policy | `issuer-service/src/services/issuance-policy.ts` | one live credential per HMAC'd identity, cool-down (R-2) |

**Remaining duplication (deliberate, low risk):**

| Item | Copies | Note |
|---|---|---|
| Poseidon | `wallet-sdk/src/poseidon-hash.ts` (@noble/curves Poseidon over q; constants from `circuits/scripts/gen-poseidon-constants.mjs`, also written to the vendored circomlib fork) | One implementation: `e2e-halp.mjs`, the tests and the benches call `PoseidonHash`, so they match the circuit (KATs: `test/poseidon-bls12381.test.mjs`). Until 2026-12-17 all of them used circomlibjs's BN254 Poseidon. |
| Circuit artifacts | `circuits/build/`, `wallet-sdk/circuits/`, `verifier-service/circuits/` (vk only) | byte-identical. The e2e test and the benches read wasm and zkey from `circuits/build/`. `bench-verifier` and `bench-emit-csv` read the vk from `verifier-service/circuits/`, and `e2e-halp` reads it from `circuits/build/` |
| Challenge endpoint | `POST /auth/challenge` and legacy `GET /auth/challenge` | drop GET when the wallet is wired |

---

## 8. Defects

Found and fixed problems, kept for the record. Rows keep the names and numbers of their time (for example BN254, Baby
JubJub, the ban tree), so **do not copy protocol details from this table**.

Remediation plan, scores and implementation log: [docs/defect-remediation-plan.md](docs/defect-remediation-plan.md).
Phase 1 reproductions (against commit `1d08511`): `wallet-sdk/test/investigation/phase1-defects.mjs`
(historical: it loads `babyjub-noble`, removed by the port, so it runs only at that commit).

| # | Where | Problem / status |
|---|---|---|
| ~~G-1~~ **fixed 2026-12-07** | `registry-service` | Anyone who saw a nullifier could ban that user (unauthenticated register, one global tree); spellings of one value became separate leaves. **Fix:** G-1a keys by value (`canonicalNullifier`, (0, 2^252)); G-1b one tree per domainHash, writes Ed25519-signed by the key configured for that domain (403 / 401 otherwise, ±60 s, nonce once), hash-chained audit log; the verifier signs with `VERIFIER_REGISTRY_KEY` and reads only its own domain's root. No circuit change. Tests: `test/registry-domains.test.mjs`, `test/self-revoke.test.mjs`; live cross-process check |
| ~~G-2~~ **fixed 2026-12-07** | `verifier-service/src/routes/revocation.ts` | Self-revoke banned **any** nullifier with no proof; the admin key defaulted to `halp-admin-dev-key` and was compared with `!==`; both routes answered success when the registry write failed. **Fix:** self-revoke takes a fresh proof with purpose `self-revoke` and runs `verifyLoginRequest()` (pinned `ISSUER_PUBLIC_KEYS`, challenge consumed first), revoking the nullifier from the verified signals; `ADMIN_API_KEY` required ≥ 32 bytes, constant-time compare, no default; 502 when the registry write fails. Tests: `test/self-revoke.test.mjs`, `test/verifier-secrets.test.mjs` |
| ~~G-3~~ **fixed 2026-12-07** | `wallet-sdk/src/master-secret-manager.ts` | The KEK was SHA256 of a constant string (PoC decrypted the keychain blob); keytar fell back to memory silently. **Fix:** random 32-byte KEK in the keychain, AES-256-GCM with DID+metadata AAD, v1 blobs migrated, fail closed without keytar (dev: memory + warning), scrypt passphrase export/import. No new dependency. Test: `test/master-secret.test.ts` |
| ~~G-4~~ **fixed 2026-12-07** | all services | A registry restart lifted every ban (PoC); verifier, wallet state vanished. **Fix:** append-only JSONL logs in `HALP_DATA_DIR` (fsync, 0600, corrupt → refuse, torn tail cut, audit log hash-chained), replayed at boot: registry (roots re-checked), verifier challenges / nonces / sessions / revocations, wallet credentials, issuer policy; every service refuses to start without `HALP_DATA_DIR` outside development. Not persisted: the issuer request queue and BBS+ key (Stage 5). Tests: `test/restart-persistence.test.mjs`, `test/registry-domains.test.mjs` |
| ~~G-5~~ **fixed 2026-12-07** | `auth-orchestrator.ts`, `challenge-manager.ts`, `auth-checks.ts` | A captured login replayed under a new challenge on another instance / after a restart (PoC); the challenge was sampled mod r_BLS. **Fix:** required `LoginContext` (challengeId, challenge, registryRoot, purpose) + issuer pk in the `HALP_AUTH_V2` transcript; SNARK `challenge` = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p; challenges rejection-sampled < p_BN254 and consumed before any check; `verifyLoginRequest()`. No circuit change. Tests: `test/login-context.test.ts`, `test/challenge-binding.test.mjs`, 4 e2e rejection cases. *Since 2026-12-17:* mod q and < q (BLS12-381) *2026-12-23:* `HALP_AUTH_V3`, no registry root in the context. |
| ~~G-6~~ **fixed 2026-12-07** | `auth-orchestrator.ts` | `AuthPackage.blindingFactorHex` was serialized; with `r`, `C_bj − r·H = ms·G_bj` linked every login across domains (PoC). **Fix:** field removed, `r` in module-private prover state; `toWire()` / strict `parseAuthPackage()`. Test: `test/wire-format.test.ts` |
| ~~G-7~~ **fixed 2026-12-07** (doc) | `crossgroup-bounded.ts` docstring | Claimed 2^-120; the rational-witness attack succeeds with ≈ 2^-8. **Fix:** docstring states the attack and that system soundness rests on the circuit's `Num2Bits(129)`. Test: `test/circuit-bounds.test.mjs` (ms = 2^129 and ℓ_bj + 5 rejected). **PQ plan 1a (2026-12-09):** `verifyAuth` now fails closed without the SNARK commitment, and λs = 105 is justified by the circuit-bound condition (§5.8). Test: `test/legc-rational-witness.test.mjs`. *Since 2026-12-17:* Jubjub, λs = 106, aliases shifted by ℓ_J |
| ~~G-8~~ **fixed 2026-12-07** | `challenge-manager.ts`, `auth-challenge.ts` | Registry down → a SHA256 placeholder root (not a Poseidon root, ≥ p) was issued; availability, not a bypass. **Fix:** no valid root (2 s timeout, 64 hex < p) → `RegistryUnavailableError` → **503 + Retry-After**. A cached signed root is a policy option (plan Q4). Test: `test/registry-root-failclosed.test.mjs`. *Since 2026-12-17:* 64 hex < q *2026-12-23:* a challenge no longer needs the registry; the same fail-closed rule now applies to the ban lookup (503). Test: `test/ban-check.test.mjs` |
| ~~G-9~~ **fixed 2026-12-07** | `jwt-manager.ts`, `secrets.ts` | `JWT_SECRET` defaulted to `dev-secret` (PoC forged a token). **Fix:** required ≥ 32 bytes (placeholders refused; dev → random per process), HS256 pinned, `iss`/`aud` = VERIFIER_DOMAIN, `jti`, 15-min `exp`. Test: `test/verifier-secrets.test.mjs` |
| ~~G-10~~ **fixed 2026-12-07** | `bbs-noble.ts`, `crossgroup-bounded.ts`, `crossgroup-eq-bits.ts` | Finishing one commit state twice leaked `ms` (PoC, both legs). **Fix:** finish marks the state finished, drops the nonces, and a second finish throws. Test: `test/single-use-state.test.ts` |
| ~~G-11~~ **fixed 2026-12-07** | `circuits/halp-auth.circom`, verifier | `domainHash` was a **private** circuit input, and no verifier compared it with its own domain. A banned holder picked `d_fake`, got a nullifier not in the tree, and logged in: a PoC with the real registry tree and the verifier's vk accepted 3/3 forged logins. Each `d_fake` was also a fresh Sybil identity on the same domain. **Fix:** `domainHash` is public input 6 (in place of `bbsFingerprint`); `verifyLogin` rejects if the transcript or public `domainHash` ≠ `PoseidonHash.domainHash(own domain)`, and checks that P, Nf, nonce, C_bj and the SNARK challenge equal the package. Regression tests: `test/domainhash-forgery.test.mjs`, `test/domain-binding.test.ts`, and 4 new e2e rejection cases. Needs a new zkey (single-party dev setup, §3) Only meaningful together with G-12: the verifier's expected domain must be its own configured one |
| ~~G-12~~ **fixed in code 2026-12-07; HTTP wiring pending (Stage 6)** | wallet UI/SDK, `auth-challenge.ts`, `challenge-manager.ts`, Stage 6 step list | The login domain was a free string chosen by the client: the wallet UI had a domain text box independent of the verifier URL, POST `/auth/challenge` copied `domain` from the body, legacy GET used `'default'` for everyone, and the Stage 6 steps took the expected domain from the stored (client) challenge. Nothing was canonicalized. A PoC with the real ChallengeManager and registry showed: (S1) `evil.example` naming `bank.example` harvested the user's bank nullifier (cross-site link); (S2) with G-1 it banned the user at the bank; (S3) a banned user got fresh nullifiers at the real bank with `BANK.example` / `bank.example.` / `bank.example:443`, reopening G-11. **Fix (option A):** one `canonicalizeDomain` (`wallet-sdk/src/domain.ts`) used by the wallet, the verifier and `PoseidonHash.domainHash`; the wallet takes the domain from the verifier's https origin (`domainFromOrigin` / `loginDomain`, http only for loopback) and refuses a mismatching challenge; the verifier requires `VERIFIER_DOMAIN` (refuses to start without it unless `NODE_ENV=development`, then warns), issues challenges only for it, rejects other client domains with 400, and `expectedDomainHash()` takes no argument. Regression: `test/domain-origin.test.mjs`, `test/domain.test.ts`. **Still open until Stage 6:** wallet-service `/authenticate` must call `loginDomain`; `/proof/verify/hybrid` must run the steps (both 501). No verifier-signed challenge (option B): cross-device flows where the wallet cannot see the TLS origin are not supported |
| ~~G-13~~ **fixed 2026-12-07** | `verifier-service/src/services/snark-verifier.ts` | Found while fixing G-2: the vk path pointed at `src/circuits` / `dist/circuits`, which do not exist, so the verifier never loaded its key (every proof would have been rejected). Now `verifier-service/circuits/`. Covered by `test/self-revoke.test.mjs` |
| ~~G-14~~ **fixed 2026-12-23** | `registry-service/src/services/indexed-merkle-tree.ts` | Found in the 2026-12-23 review. Every unused tree slot held `Poseidon3(0,0,0)`, the hash of the leaf (low = 0, next = 0, idx = 0) that the circuit accepts as "end of the list" for any nullifier. A banned holder pointed the non-membership proof at an unused slot and got a **valid** Groth16 proof against the current root (PoC with the real registry tree and dev key). Only the verifier's registry lookup (step 6) stopped the login, so the SNARK did not enforce revocation. **Fix:** every empty node, leaf or subtree, is the field element 0; opening an empty slot needs a Poseidon3 preimage of 0. No circuit or key change. Side effect: the empty-tree root is now the all-zero-sibling root that `e2e-halp.mjs` and the circuit tests use. A registry audit log from before the fix cannot be replayed (refuse to start, as after the port). Test: `test/registry-empty-slot.test.mjs` (with a positive control: the same forgery verifies under the old encoding) *2026-12-23 (later):* the tree and this test were removed with the in-circuit ban proof |
| ~~G-15~~ **fixed 2026-12-23** | `wallet-sdk/src/vk-pin.ts`, `e2e-halp.mjs` | Found in the 2026-12-23 review. The prover's checks (`assertZkeyPinned`, `assertZkeyWellFormed`) cover the vk and δ, not the proving key's query sections. A key with the pinned vk whose L entry for `masterSecret` is shifted by a point E passes both; its proofs fail verification but carry e(E, δ2)^ms, computable from public data, so whoever supplies the zkey links every login across domains (PoC: same tag for one holder at two domains). `docs/pq-claim.md` condition 3 wrongly said δ ≠ 0 was enough. **Fix:** `openPinnedProver(zkey, pin)` runs both key checks once and verifies every proof under the pinned vk, never returning one that fails (≈ 11 ms per proof); e2e proves through it and adds the rejection case `taggingZkeyRefused`. Test: `test/zkey-query-tamper.test.mjs`. Still open: the Stage 6 wallet prover must use it |
| ~~R-1~~ **already fixed; pinned 2026-12-07** | `circuits/halp-auth.circom:329` | Review asked for a strict decomposition of the 252-bit nullifier: it already uses `Num2Bits_strict` (AliasCheck); `LessThan(252)` inputs are all < 2^252. A witness claiming `low252(H + p)` is rejected. No circuit change. Test: `test/circuit-bounds.test.mjs`. *2026-12-17:* on BLS12-381 it is the 255-bit `Num2Bits_strict` of the vendored circomlib fork (the stock 254-bit one rejects ≈ 55% of honest users there: every hash ≥ 2^254, ≈ 45%, and through its AliasCheck constant also those in (q − 1 − 2^254, 2^254), ≈ 10%), and the rejected alias is `low252(H + q)` *2026-12-23:* no longer applies; the circuit constrains `Nf` to the whole Poseidon output, and `Nf + q` is refused by the parser, `verifyLogin`, snarkjs and the registry |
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
#   bbs-cfrg, bbs-cfrg-blind, bbs-pseudonym (CFRG test vectors) run in the loop above
#   ban-check (revocation) · challenge-binding (G-5) · circuit-bounds (G-7) · domainhash-forgery (G-11) · domain-origin (G-12)
#   registry-domains (G-1, G-4) · self-revoke (G-2, G-13) · verifier-secrets (G-9, admin key)
#   restart-persistence (G-4) · issuance-policy (R-2) · vk-pin (R-3, PQ 1b) · export-keys-verify (PQ 1b)
#   legc-rational-witness (G-7, PQ 1a) · zkey-query-tamper (G-15)
#   groth16-bls12381 · circomlib-bls12381 · poseidon-bls12381 (BLS12-381 port; jubjub-noble runs in the loop above)
node e2e-halp.mjs                 # complete Legs A+B+C + 18 rejection cases → bench-results.json (refuses unpinned or malformed keys)
node bench-pic.js                 # Leg C operating points → bench-pic.json (needed by the next two)
node bench-verifier.mjs           # verifier-side cost → bench-verifier-results.json
node bench-emit-csv.mjs           # eval_figures/data/*.csv (N_PIC_BITS=0 skips the slow bits baseline)
node bench-nym.mjs                # CFRG pseudonyms vs HALP → scratch/bench-nym/ (about 10 min; set BENCH_OUT_DIR)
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

## 10. Remaining work

Stage 5 connects issuance over HTTP; Stage 6 connects the login.

```
ISSUANCE (once per credential)
  wallet:  ms (128-bit, keytar)  ──holderCommit──►  {C = s'·h0 + ms·h1, PoK}
  issuer:  verify PoK, vet attributes, blindSign  ──►  {A, e, s''}, pk
  wallet:  unblind → (A, e, s) over [ms, attrs], verify, store {VC, sig, pk}

LOGIN (every session, per domain)
  wallet:   domain = loginDomain(verifierUrl, challenge)      (verifier origin; mismatch → refuse)
  verifier ──► {challengeId, challenge, domain = VERIFIER_DOMAIN}
  wallet:   nonce, P, Nf ; proveAuth({context = the challenge record, purpose 'login', issuerPk})   [done, G-5]
            Groth16 (Leg B) on fresh C_bj with snarkLegBInputs (challenge binding)                   [done]
  wallet ──► {challengeId, package: toWire(pkg), proof, publicSignals}    (no r)                  [done, G-6]
  verifier: verifyLoginRequest(body, {purpose 'login', ISSUER_PUBLIC_KEYS, vk, VERIFIER_DOMAIN})   [done, G-5]
            → JWT (jwtManager.sign, sub = pseudonym) + sessionTracker.recordSession              [Stage 6]

REVOCATION
  admin / IDS / proven self-ban [done, G-2] ──► signed write into the verifier's own ban list [done, G-1]
```

1. Issuer `/credentials/request` + `/approve`: accept `BlindCommitMsg`, return `PartialSigMsg`; wallet keeps `s'` until approval, then unblinds. `/approve` must call `issuancePolicy().recordIssued(idKey, …)` and issuer-side revocation `recordRevoked` (R-2); persist the request queue (`openLog`).
2. Move the Groth16 glue out of `e2e-halp.mjs` into an SDK module; wire it into `wallet-service /authenticate`. The request must carry the **verifier URL**, not a domain: derive the domain with `loginDomain(verifierUrl, challenge)` and refuse on `DomainMismatchError` (G-12). The wallet-service makes the HTTPS call itself, so it sees the real host.
3. Implement `/proof/verify/hybrid`: call `verifyLoginRequest(body, {purpose: 'login', …})` (it already consumes the challenge, checks the domain, the pinned issuer keys, Groth16 and the ban list), feed the IDS on failure like `/admin/self-revoke`, then `sessionTracker.recordSession` + `jwtManager.sign`. Set `ISSUER_PUBLIC_KEYS`.
4. Update the wallet and verifier UIs.
5. Open: R-2 permanent fix (decide on `docs/r2-identity-bound-ms.md`, then build), R-3 multi-party ceremony (pinning is done; a new setup means a new `VK_SHA256`; since the BLS12-381 port it includes HALP's own phase 1, `docs/defect-remediation-plan.md` §5); the Stage 6 SDK prover must prove only through `openPinnedProver` (pin, δ check and a self-check of every proof, G-15); and the UIs: the verifier UI's self-revoke form still sends the old `{nullifier, domain}` body, which is refused.
6. Shown attributes: the package carries them only as numbers (`m_i`, a hash of the text). For a real login the verifier also needs the readable text, and must hash it itself and compare. The package has no field for it yet.
7. Planned changes to the protocol (`TODO.md`), **not built**:
   - **Daily IDs:** an ID for "this website, today" instead of only "this website". `domainHash` is a public input that is computed outside the circuit, so this should need no new circuit or key.
   - **Standard BBS:** issuance and Leg A on the CFRG drafts instead of HALP's own BBS+ ([docs/pq-migration-plan.md](docs/pq-migration-plan.md), phases 5 and 6).
   - **Written privacy proof** (phase 7).
