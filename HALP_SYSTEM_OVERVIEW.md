# HALP — System Overview and Protocol Flow

> **Matches the code of 2026-12-26** (branch `daily-ids`, from `a1-migration` `bb3063f`; not committed yet). Every
> formula, message field and check below was read from the code; file names are given so that you can look them up.
> Since 2026-12-26 the login has **no Leg C**: the master secret is a committed public input of the Groth16 proof
> (method A1, [docs/a1-migration.md](docs/a1-migration.md)). A website can now also ask for **daily IDs**
> ([docs/daily-ids.md](docs/daily-ids.md)); permanent IDs are unchanged and stay the default. `HALP_SYSTEM_OVERVIEW.pdf` is **older** and describes
> designs that no longer exist (BN254, ban tree, Leg C).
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
| "Groth16 over BN254", "Baby JubJub", "Jubjub commitment `C_bj`" | Groth16 over BLS12-381. Since 2026-12-26 there is no Jubjub point and no `C_bj` in a login (§5.1) |
| "Three proofs: Leg A, Leg B, Leg C (cross-group equality)" | Two proofs and one link: Leg A (BBS+), Leg B (Groth16, with `ms` as a **committed** public input) and the **D-link**, one Schnorr equation that shares Leg A's response for `ms` (§5.1) |
| "`ms` is 128 bits" | New secrets are uniform mod q (255 bits) since 2026-12-26. Secrets stored under the old 128-bit rule still work (§2.3, §5.9) |
| "Standard (CFRG) BBS" | HALP's own BBS+ implementation. Moving to the CFRG standard is planned (§10) |
| "HALP is post-quantum secure" | Only **privacy** is argued against quantum computers. Forgery is not prevented (§5.9) |
| "Everlasting" or "perfect" unlinkability | Computational: it rests on the Poseidon hash (§5.9) |
| "The verifier's key is the snarkjs verification key" | It is that key **plus δ1**, pinned as `VK_SHA256_D1`. Without the pin a website can be fooled (§5.8) |
| "Daily IDs make a person's visits unlinkable" | The **ID** differs from day to day. Visits on one day are linked on purpose, and IP address, cookies, timing and shown attributes can still link days (§5.6) |
| "A ban is permanent" | At a website with permanent IDs, yes. A ban on a daily ID ends with the day (§6) |
| "Users log in over HTTP" | The protocol runs end to end in one process; the HTTP login route answers 501 (§0) |

---

## HALP in one page

**Goal.** A person has one credential from an issuer and logs in to many websites with it. Each website sees a
stable ID for that person, so it can keep an account and ban it. Two websites cannot tell that their IDs belong
to the same person.

**Idea.** The credential contains a secret number `ms` that only the wallet knows. The ID for a website is a hash
of `ms` and the website's domain. The wallet proves in zero knowledge that the ID was made from the `ms` inside a
valid credential.

**Two kinds of ID.** A website chooses one: a **permanent** ID (the same at every login, for accounts; the default),
or a **daily** ID (new every UTC day, for "one vote per person per day" without following anyone across days). The
proofs, the circuit, the keys and the login size are the same for both; only one hash input differs (§2.2).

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
  W -- "4 · ID + two proofs + link" --> V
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

**What a login proves.** Two proofs and one link, all tied to the same website and the same challenge.

| Part | Says | Technique |
|---|---|---|
| **Leg A** | "I hold a credential signed by this issuer. Here are the attributes I choose to show." | BBS+ proof |
| **Leg B** | "This ID is the hash of the secret inside `D` and your domain." | Groth16 SNARK; `ms` is a committed public input, sent only as the hiding point `D` |
| **D-link** | "The secret inside `D` is the secret in my credential." | One Schnorr equation that reuses Leg A's own response for `ms` |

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

There is one implementation: the hidden-`ms` design ("Option 1"; design notes in
[docs/option1_hidden_ms_link_proof.md](docs/option1_hidden_ms_link_proof.md)), with the link between the
credential and the SNARK made by method **A1** since 2026-12-26 ([docs/leg-c-decision.md](docs/leg-c-decision.md),
[docs/leg-c-checks.md](docs/leg-c-checks.md), [docs/a1-migration.md](docs/a1-migration.md)). The cross-group
Leg C of before (Jubjub commitment `C_bj`, `Num2Bits(129)`) is gone.

| Part | Status |
|---|---|
| Cryptography — `wallet-sdk/src/{bbs-noble, blind-issuance, groth16-committed, auth-orchestrator}.ts` + `circuits/halp-auth.circom` | Complete and tested in-process (`wallet-sdk/test/*`, `wallet-sdk/e2e-halp.mjs`). Groth16 on BLS12-381 with a **dev-only** key (§3) |
| Evaluation — `wallet-sdk/e2e-halp.mjs`, `bench-verifier.mjs`, `bench-nym.mjs` | Measure this stack. `bench-emit-csv.mjs`, `bench-pic.js` and `gen-paper-tables.mjs` (the paper's figure and table pipeline) still load the removed Leg C modules and stop at start; they are rebuilt with the paper tables (§9) |
| HTTP services — registry, challenge, revocation, DID, request queue, credential storage | Running |
| Verifier pipeline `verifyLoginRequest()` (§5.5, steps 2–6) | Implemented and tested; used by `/admin/self-revoke` (G-2). `/proof/verify/hybrid` will call it in Stage 6 |
| Daily IDs — `wallet-sdk/src/id-scope.ts`, `verifier-service/src/services/daily-bans.ts`, `VERIFIER_ID_SCOPE=daily` | Implemented and tested in the SDK, `e2e-halp.mjs` and the verifier (challenge, `verifyLoginRequest`, bans, `/admin/revoke`, `/admin/self-revoke`). The HTTP login route is the same 501 as for permanent IDs |
| Session tracker (pseudonym→nullifier), JWT issuance | Hardened (G-9) but **not called yet** — the login route (Stage 6) issues them. IDS counters are fed by the self-revoke route only |
| Required configuration (all services refuse to start without it unless `NODE_ENV=development`, which uses random values / memory with loud warnings) | **all:** `HALP_DATA_DIR` (G-4). **verifier:** `VERIFIER_DOMAIN`, `JWT_SECRET` and `ADMIN_API_KEY` (≥ 32 bytes), `VERIFIER_REGISTRY_KEY` (Ed25519 seed, G-1b), `VK_SHA256_D1` (pinned fingerprint of the verification key **with δ1**, R-3 and A1; `VK_SHA256` alone is refused); `ISSUER_PUBLIC_KEYS` for any proof verification (503 otherwise); optional `VERIFIER_ID_SCOPE` = `permanent` (default) or `daily`, anything else is refused. **registry:** `REGISTRY_VERIFIERS` (domain → Ed25519 public key). **issuer:** `ISSUER_POLICY_SECRET`, `ISSUER_IDENTITY_ATTRIBUTE` (R-2) |
| Persistence (G-4) | Append-only JSONL logs in `HALP_DATA_DIR` (fsync per record, files 0600), replayed at boot: registry audit log (hash-chained), verifier challenges / nonces / sessions / revocations and one file per day of daily bans, wallet credentials, issuer issuance policy |
| HTTP issuance and login | **Not wired yet** — `/credentials/approve`, `/proof/verify/hybrid`, `/api/wallet/request-credential`, `/api/wallet/authenticate` answer **501** (§10) |

**Main properties:**

| Property | How it is achieved |
|---|---|
| Issuer never sees `ms` | Blind BBS+ issuance: `ms` is message 0, committed with a blinding `s'` |
| Cross-domain unlinkability | No value is shown that is the same at two domains: Leg A is re-randomised, `D` is a fresh, perfectly hiding commitment to `ms`, the Groth16 proof `(A, B, C')` is fresh, `P` is per-session, `Nf` differs per domain. Argued against quantum computers in §5.9 |
| Unlinkability across days at one website (only with daily IDs) | `Nf_day` is a hash of `ms`, the website and the day; every other value is fresh as above. The wallet takes the day from its own clock and never gives one website both kinds of ID (§5.3). Not hidden: §5.6 |
| BBS+ ↔ SNARK binding | The D-link (Leg A's response for `ms` opens `D`) and the committed-input Groth16 check on `D`, all under one Fiat–Shamir challenge |
| Revocation | Static per-domain nullifier `Nf`, public at login; the verifier refuses it if it is in its domain's ban list (not proved in the SNARK since 2026-12-23). A ban on a daily ID lasts until the day ends (§6) |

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
| Whoever ran the Groth16 setup | Destroying the setup secret | It can forge Leg B, so it can log in under false IDs. It cannot break privacy, because the wallet checks the key, its δ1, and each proof (§5.8) |

### 1.3 Who may work together

This is the collusion model. The formal proof is not written yet (`TODO.md`, plan Phase 7); the reasons below are
the argument it has to formalise.

| Working together | Can they link one person's accounts? | Why |
|---|---|---|
| Website + website | No | `Nf` values differ per site; computing one from another needs `ms` |
| Issuer + websites | No | The issuer never sees `ms`, and login values do not repeat anything from issuance |
| Registry + websites | Not from the values | The registry sees only `Nf`, `domainHash` and time. A shared registry could still **match login times** across sites |
| Any of them + a later quantum computer | Only by searching for `ms` | About 2^127 steps for one chosen person with a full-size `ms`; about 2^64 for a secret stored under the old 128-bit rule, until it is re-issued (§5.9) |

In every row, **attributes the person chose to show** and network data (IP address, timing) can still link logins.

### 1.4 Processes and ports

| Actor | Process / code | Port | Holds (long-term state) |
|---|---|---|---|
| **Issuer** | `issuer-service` (Fastify) | 3001 | Issuer DID, pending requests (in memory until Stage 5 reworks `/request`), issuance policy (one live credential per identity, HMAC-keyed, persisted, R-2). BBS+ key to come with blind issuance |
| **Verifier / Relying party** | `verifier-service` (Fastify) | 3002 | **`VERIFIER_DOMAIN`** (G-12), **`ISSUER_PUBLIC_KEYS`** (pinned, G-5), Groth16 verification key with δ1 (`verification_key_with_delta1.json`, pinned by `VK_SHA256_D1`), live challenges, used session nonces, session table (pseudonym→nullifier), IDS counters, revocation log, `JWT_SECRET` (G-9), `ADMIN_API_KEY` (G-2) , `VERIFIER_REGISTRY_KEY` (G-1b) — state persisted in `HALP_DATA_DIR` (G-4) |
| **Registry** | `registry-service` (Fastify) | 3003 | **One ban list per domainHash** of *revoked* nullifiers; the Ed25519 public key of each domain's verifier (`REGISTRY_VERIFIERS`); a hash-chained audit log of every ban, replayed at boot (G-1b, G-4) |
| **Wallet (holder)** | `wallet-service` (Express) + `wallet-sdk` library | 3004 | Master secret `ms` (OS keychain, AES-256-GCM under a random keychain KEK, G-3; in-memory only with `NODE_ENV=development`), credentials (persisted, G-4) |
| Circuit | `circuits/halp-auth.circom` → `circuits/build/*` | — | `halp-auth.wasm`, `halp-auth_final.zkey`, `verification_key.json`, `verification_key_with_delta1.json`. `export-keys.js` copies wasm + zkey + both keys to `wallet-sdk/circuits/` and **only the two keys** to `verifier-service/circuits/` (byte-identical), with their `.sha256` pins and `setup-provenance.json` next to each copy |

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
| `q` | Order of the BLS12-381 groups, 255 bits. It is also the field of the SNARK circuit, of Poseidon and of the BBS+ messages, so `ms` is **one** number mod q everywhere. (The code sometimes calls it `r` or `r_BLS`; it is the same number) |
| `h0, h1, … , hL` | BBS+ generators in G1: `h_i` is hash-to-curve of `HALP_BBS_H_i`. `h0` is for blinding, `h1` is for `ms`, `h(i+1)` is for message `i` |
| `α1, β2, γ2, δ1, δ2` | Groth16 key points (`α1, δ1` in G1; `β2, γ2, δ2` in G2). The committed-input method needs `γ2 = g2`. `δ1` is in the proving key only, so it is published next to the verification key |
| `IC_0 … IC_6` | The verification key's points for the six public inputs (plus a constant). `IC_ms = IC_6` is the point of `masterSecret` |
| `VK_SHA256`, `VK_SHA256_D1` | SHA-256 of the canonical JSON of the verification key, and of the key **with** `vk_delta_1` added. Websites pin `VK_SHA256_D1` |
| `L` | Number of signed messages, including `ms` (10 in the test credential) |
| `x ←$ S` | `x` is drawn at random from `S` |
| `‖` | Concatenation of bytes |

SHA-512 (for `c`) and SHA-256 (for `ch`) are the Fiat–Shamir hashes. `Poseidon` is used for all values that the
circuit must compute.

### 2.2 How every login value comes from `ms`

**Figure 3. Derivation map.** The left side is the secret; the right side is the other input of each formula.
Red never leaves the wallet. Yellow is fresh random at each login. Green is sent.

```mermaid
flowchart LR
  MS(["ms<br/>master secret"])
  NF["<b>Nf</b> = Poseidon(<br/>ms, domainHash)<br/>same at every login here"]
  P["<b>P</b> = Poseidon(ms,<br/>sessionNonce, domainHash)<br/>new each login"]
  DD["<b>D</b> = ms·IC_ms + v·δ1<br/>new each login"]
  DH["domainHash<br/>= Poseidon(domain)"]
  N["sessionNonce<br/>new each login"]
  V["v<br/>new each login"]

  MS --> NF
  MS --> P
  MS --> DD
  NF --- DH
  P --- DH
  P --- N
  DD --- V

  classDef secret fill:#fee2e2,stroke:#b91c1c,color:#1f2937
  classDef rnd fill:#fef9c3,stroke:#a16207,color:#1f2937
  classDef pub fill:#dcfce7,stroke:#15803d,color:#1f2937
  class MS secret
  class V,N rnd
  class NF,P,DD,DH pub
```

`sessionNonce` is random **and** sent; `v` is random and stays in the wallet.

**Daily IDs.** The figure shows a permanent ID. For a daily ID, one number changes: `contextHash` takes the place of
`domainHash` in `Nf`, in `P`, in the transcript and in the circuit's public input. Nothing else changes.

**Figure 3b. The two kinds of ID.** A login shows one of them, never both. `ms` is the same secret in both.

```mermaid
flowchart LR
  MS1(["ms"])
  MS2(["ms"])
  DH["domainHash<br/>the website"]
  DAY["day<br/>today, UTC"]
  CTX["<b>contextHash</b><br/>= Poseidon(TAG_DAILY,<br/>domainHash, day)"]
  NP["<b>permanent ID</b><br/>Nf = Poseidon(ms, domainHash)<br/>never changes"]
  ND["<b>daily ID</b><br/>Nf_day = Poseidon(ms, contextHash)<br/>new every day"]

  MS1 --> NP
  DH --> NP
  DH --> CTX
  DAY --> CTX
  CTX --> ND
  MS2 ----> ND

  classDef secret fill:#fee2e2,stroke:#b91c1c,color:#1f2937
  classDef calc fill:#f1f5f9,stroke:#475569,color:#1f2937
  classDef pub fill:#dcfce7,stroke:#15803d,color:#1f2937
  class MS1,MS2 secret
  class DH,DAY,CTX calc
  class NP,ND pub
```

`day` = whole days since 1970-01-01 UTC (2026-12-26 is day 20813). `TAG_DAILY` is the ASCII text `HALP_DAILY_V1` read
as a number. It is chosen so that a `contextHash` can never be the `domainHash` of some website: no 31-byte piece of a
domain can take that value (argument and test in [docs/daily-ids.md](docs/daily-ids.md) §3).

### 2.3 Every value: who creates it and where it goes

| Symbol | What it is | Created by | Leaves the wallet? |
|---|---|---|---|
| `ms` | Master secret, uniform mod q (`FieldOperations.randomMasterSecret`, 48 random bytes mod q; stored with `msBits = 255`). Secrets stored before 2026-12-26 under the old rule (`msBits = 128`, `ms < 2^128`) are still accepted | Wallet, once per holder (`MasterSecretManager`) | **Never** |
| `s'` | Blinding of the issuance commitment | Wallet, per issuance (`holderCommit`) | Never; kept until `holderUnblind` |
| `(A, e, s)` | BBS+ signature over `[ms, attr_1 … attr_L]` | Issuer produces `(A, e, s'')`; wallet sets `s = s' + s''` | No; only proofs derived from it leave |
| `v`, `ρ_v` | Randomness of `D` and its Schnorr nonce, uniform mod q | Wallet, **fresh every login**, never reused, also not on a retry (`proveAuth`) | Never: `C − C' = v·G1` would reveal `v`, and then `D − v·δ1 = ms·IC_ms` is the same at every site |
| `D` | `ms·IC_ms + v·δ1`: the committed public input of Leg B. Perfectly hiding | Wallet, per login | Yes |
| `T_D`, `z_v` | D-link commitment `ρ_ms·IC_ms + ρ_v·δ1` and response `ρ_v + c·v` | Wallet, per login | Yes |
| `(A, B, C')` | Groth16 proof with `C' = C − v·G1` in place of snarkjs's `C` | Wallet, per login | `A, B, C'` yes; `C` **never** |
| `c`, `ch` | Fiat–Shamir challenge and SNARK binding value, both from the transcript (§5.4) | Wallet and verifier, each for itself | Neither is sent: the verifier recomputes both |
| `domainHash` | `PoseidonHash.domainHash(domain)` = one Poseidon over the 31-byte chunks of **`canonicalizeDomain(domain)`** (exact host: lowercase, IDNA→punycode, one trailing dot and the port dropped; `wallet-sdk/src/domain.ts`) | Wallet, from the **verifier's origin** (`loginDomain(verifierUrl, challenge)`: https host, refuses a challenge naming another domain). The verifier computes it from its configured **`VERIFIER_DOMAIN`**, never from a request (G-12) | Yes — in the package and the transcript; the verifier uses its **own** value as public input 4 of Leg B and rejects a package with another one (G-11) |
| `contextHash` (daily IDs) | `PoseidonHash.contextHash(domain, day)` = `Poseidon(TAG_DAILY, domainHash(domain), day)` | Wallet and verifier, each for itself; the wallet uses its own day, the verifier the day of its challenge record | Yes — it is sent **in the field `domainHash`** (the wire format did not change) |
| `day`, `idScope` (daily IDs) | `utcDay(ms)` = floor(unix seconds / 86400), UTC; `idScope` = `daily` | Verifier, once, when it makes the challenge. The wallet compares the day with its **own** clock (`loginDay`) and the type with the one it stored for this website (`IdScopePins`) | Not sent by the wallet; both are inside `contextHash` |
| `sessionNonce` | Random field element per login | Wallet | Yes — public input 5 of Leg B; single-use per verifier (defense in depth; the bound challenge is the replay protection, G-5) |
| `P` pseudonym | `Poseidon(ms, sessionNonce, domainHash)` — new every login (daily: with `contextHash`) | Wallet | Yes |
| `Nf` nullifier | `Poseidon(ms, domainHash)` — **same every login to the same domain**, different across domains. Daily: `Nf_day = Poseidon(ms, contextHash)` — same all day, different the next day and at other domains | Wallet | Yes |
| `challenge`, `challengeId` | Uniform **below q**, the BLS12-381 scalar field (rejection sampling, `sampleChallenge`), plus an id; single-use (`consume` deletes it before any check), 5-min TTL | Verifier (`ChallengeManager.generateChallenge`) | Wallet proves under it: it is in the `HALP_AUTH_V4` transcript, so in `c` and in `ch` (G-5). The package carries only `challengeId` |
| `purpose` | `login` or `self-revoke` | Wallet, per proof | In the transcript; a proof for one purpose is refused for the other (G-5, G-2) |
| Session token | JWT, HS256 pinned, `iss` = `aud` = VERIFIER_DOMAIN, random `jti`, 15-min `exp`, `sub` = pseudonym; `JWT_SECRET` required, ≥ 32 bytes (G-9) | Verifier (`jwt-manager`) — Stage 6 step 7 | Given to wallet |

### 2.4 What the circuit (Leg B) proves

`circuits/halp-auth.circom`, template `HalpAuth()`, 1,125 constraints, compiled with `--prime bls12381` against
the vendored circomlib fork `circuits/vendor/circomlib-bls12381/` (only its Poseidon is used).

| Public inputs, in this order | Private inputs |
|---|---|
| `pseudonym` (P), `nullifier` (Nf), `challenge` (ch), `domainHash`, `sessionNonce`, `masterSecret` (ms, **committed**: never sent, its term is the point `D`) | none |

The order is `PUBLIC_INPUT_ORDER` in `wallet-sdk/src/groth16-committed.ts` (re-exported as `PUBLIC_SIGNAL_ORDER`).
`masterSecret` is last, so `IC_ms = IC_6`. The statement is:

```
for the ms committed in D:
  P    = Poseidon(ms, sessionNonce, domainHash)
  Nf   = Poseidon(ms, domainHash)
```

`challenge`, `domainHash` and `sessionNonce` also get a square constraint each, so they are fixed in the proof.
There is no range check on `ms` and none is needed: `ms` is one element of the field q in the credential, in `D`
and in Poseidon. (Until 2026-12-26 the circuit opened a Jubjub commitment and needed `Num2Bits(129)` to keep the
cross-group Leg C sound; both are gone.)

What the circuit does **not** prove, and who checks it instead:

| Not proved by the circuit | Checked by |
|---|---|
| That `domainHash` is the right website, or (daily IDs) that it is a `contextHash` for the right website and day | The verifier computes the value itself, from its own domain and its own challenge record (§5.5, step 4) |
| That `ms` belongs to a real credential | Leg A and the D-link |
| That `Nf` is not banned | The verifier looks it up (§5.5, step 6) |

A banned holder can therefore still build a valid proof; the verifier refuses it. For the same reason the
verifier must refuse public values ≥ q (`Nf + q` is the same field element written differently), and must refuse
the login if it gets no clear answer about `Nf`.

---

## 3. One-time setup

**Figure 4. What must exist before the first login.** "Pin" means: store a known-good value and refuse others.

```mermaid
flowchart LR
  S["Groth16 setup<br/>for the circuit"] --> PK["proving key<br/>(holds δ1)"]
  S --> VK["verification key + δ1<br/>fingerprint VK_SHA256_D1"]
  M["ms, uniform mod q<br/>made by the wallet"]
  IK["issuer key pair<br/>x, and w = x·g2"]
  VD["VERIFIER_DOMAIN<br/>in the configuration"]
  RK["verifier's Ed25519<br/>key pair"]

  M --> W["<b>Wallet</b><br/>pins VK_SHA256_D1"]
  PK --> W
  VK --> V["<b>Verifier</b><br/>pins VK_SHA256_D1 and w"]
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

1. **Groth16 setup.** It creates the proving key and the verification key. The verification key is published
   **with δ1** (`verification_key_with_delta1.json`), because the website needs δ1 for the D-link. Today this is a
   **development** key made by one party; a real deployment needs a multi-party ceremony that also outputs δ1 (R-3, §8).
2. **Issuer key.** `x ←$ Z_q`, `w = x·g2`. Every verifier stores the issuer keys it trusts. It never accepts a
   key that comes with a request.
3. **Verifier domain.** Fixed in the verifier's configuration, never taken from a request.
4. **Registry key.** The verifier signs its bans with an Ed25519 key. The registry knows which key belongs to
   which domain.
5. **Master secret.** The wallet draws `ms` once, uniform mod q, kept in the OS keychain.

Details:

| Step | Who | What is generated | Where it ends up |
|---|---|---|---|
| Compile circuit + Groth16 setup | Developer: `circuits/build-circuit.sh`, or `cd circuits && npm run build` (compile, then `trusted-setup.js`, then `export-keys.js`; `npm run setup:skip-ptau` reuses an existing ptau) | `.r1cs`, `.wasm`, `_final.zkey`, `verification_key.json`, `setup-provenance.json` (BLS12-381; dev-only ptau made by `trusted-setup.js`, since the Hermez ptau is BN254-only) | `circuits/build/`; `export-keys.js` copies them to `wallet-sdk/circuits/` and `verifier-service/circuits/` (keys only). **The current zkey (2026-12-26, BLS12-381, 1,125 constraints) comes from a single-party dev setup, phase 1 and phase 2** (`setup-provenance.json`: `devOnly: true`): whoever ran it could forge proofs. A deployment needs a multi-party phase 1 and phase 2 |
| Pin the keys (R-3, A1) | `export-keys.js`, after `verifyBuild` passes: the zkey and vk belong together, δ1/δ2 are well-formed (PQ plan 1b), `snarkjs.zKey.verifyFromR1cs` accepts the zkey for this r1cs and ptau, two independent readers of the zkey (`vk-pin.readZkeyDeltas` and snarkjs's export) give the same δ1, and the vk with δ1 passes the committed-input key checks (§5.5). If any check fails, nothing is copied | `VK_SHA256` = SHA-256 of the vk's canonical JSON (`75c2e5be0489245ddaca99b3fe67b1e521f7cac95feb8199db3fee871da4f34d`), and **`VK_SHA256_D1`** = the same for the vk with `vk_delta_1` added (`cefd12b04904ffeed6a8407d4b837c78d48fc5c3d6f0bab053289f1a47ca59ce`), written to `.sha256` files next to every copy and into `setup-provenance.json`. Earlier keys: `9deeab84…` (Leg C circuit, 2026-12-23), `68512d2f…` (ban tree), `8ae640da…` (BN254) | publish both; set `VK_SHA256_D1` on every verifier (it refuses to start otherwise, also with `VK_SHA256` alone) and give it to provers, who prove only through `openCommittedProver`: the δ1 readers, the pin, `assertZkeyWellFormed`, and a self-check of every proof under the pinned vk (`openPinnedProver`, G-15), so their privacy does not depend on who ran the setup. A new setup = new pins |
| Issuer DID | issuer `did-manager` + `key-manager` | `did:local:…` + key | in memory |
| Issuer BBS+ keys | `BlindIssuance.issuerKeyGen()` | BLS12-381 `sk`, `pk ∈ G2` | to be held by the issuer service (Stage 5); verifiers must **pin** `pk` |
| Registry ban lists | `registry-service` boot (`DomainRegistry.open`) | one set per domain, rebuilt by replaying the audit log (refuse to start on a broken chain, a malformed record, or a log written by the tree design) | `HALP_DATA_DIR/registry-audit.jsonl` |
| Verifier ↔ registry key | `generateRegistryKeyPair()` (wallet-sdk) | Ed25519 seed + public key | seed → verifier `VERIFIER_REGISTRY_KEY`; public key → registry `REGISTRY_VERIFIERS` for the verifier's domain |
| Holder master secret | wallet, first use | `ms`, uniform mod q | OS keychain: AES-256-GCM under a random 32-byte KEK stored in the keychain, AAD = DID + metadata; v1 (constant-key) blobs re-wrapped on read; passphrase export with scrypt (G-3). Metadata = `{msBits, createdAt, version}`. Storage rule: `msBits = 255` with `ms < q` (new), or `msBits = 128` with `ms < 2^128` (stored before 2026-12-26); anything else is refused. Since PQ plan 1c (2026-12-09), no G1 "base pseudonym" is derived or stored. Old blobs that hold one still load; the field is ignored and dropped on re-wrap, import and export |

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
- Issuance is unchanged by A1 (2026-12-26). At login the only new commitment to `ms` is `D`, with new randomness each time.
- **One live credential per person** is an issuer rule, not cryptography (R-2, §8). After a revocation there is a
  waiting time (30 days by default). A new credential has a new `ms`, and therefore new IDs.
- **Over HTTP today:** the request queue (`/credentials/request`, `/pending`, `/reject`, `/request-status/:id`)
  runs; `/credentials/approve` answers 501 (§10).

---

## 5. Login — two proofs and a link, one challenge

Code: `wallet-sdk/src/auth-orchestrator.ts` (Leg A, the D-link, the shared challenge, the call to Leg B),
`wallet-sdk/src/groth16-committed.ts` (committed-input Groth16, key checks), `circuits/halp-auth.circom` (Leg B),
`verifier-service/src/services/auth-checks.ts` (verifier). The complete run is `wallet-sdk/e2e-halp.mjs`.

### 5.1 The two proofs and the link that ties them

| Part | Group | Code | Proves | Size (binary) |
|---|---|---|---|---|
| **Leg A** — credential | BLS12-381 G1 | `bbs-noble.ts`: `proveHiddenCommit`, `proveHiddenFinish`, `verifyHidden` | The wallet holds an issuer signature `(A, e, s)` on `[ms, attributes]`. It shows chosen attributes and **never** `ms` | 656 B with 9 hidden messages; in general 368 + 32 per hidden message |
| **Leg B** — identity | BLS12-381 (Groth16) | `halp-auth.circom`, `snarkjs`, `groth16-committed.ts` | The statement of §2.4 for the `ms` committed in `D` | 192 B (`A`, `B`, `C'`) |
| **D-link** | BLS12-381 G1 | `auth-orchestrator.ts` | The `ms` committed in `D` is the `ms` of Leg A | 128 B (`D`, `T_D`, `z_v`) |

Plus 160 B for the five public values (`P`, `Nf`, `domainHash`, `sessionNonce`, and `ch`, which the verifier
recomputes but which is counted). Total **1,136 B** in binary, about 2,650 B as the JSON that is sent (2,652–2,653 B in the runs; `e2e-halp.mjs`,
`binarySize` in `auth-orchestrator.ts`).

**Figure 6. Why the parts cannot be mixed.** Each box can only be proved with its own `ms`. The two links force all
of them to be the same `ms`.

```mermaid
flowchart LR
  A["<b>Leg A</b><br/>ms inside the<br/>signed credential"]
  L["<b>D-link</b><br/>ms inside D<br/>= ms of Leg A"]
  B["<b>Leg B</b><br/>ms inside D<br/>gives Nf and P"]
  A == "link 1<br/>same response ŝ_ms" ==> L
  L == "link 2<br/>same point D" ==> B
  B --> R(["So Nf and P come from<br/>the credential's own ms"])

  classDef a fill:#e0e7ff,stroke:#4338ca,color:#1f2937
  classDef b fill:#ffedd5,stroke:#c2410c,color:#1f2937
  classDef c fill:#dcfce7,stroke:#15803d,color:#1f2937
  classDef out fill:#f1f5f9,stroke:#475569,color:#1f2937
  class A a
  class B b
  class L c
  class R out
```

**Why is the link so small?** Leg A and Leg B use the same curve, and the circuit's field is the BBS+ message field
q. So `ms` is the same number in the credential, in `D` and in Poseidon. Groth16's verifier would compute
`ms·IC_ms` from the public input; the wallet sends the hiding point `D = ms·IC_ms + v·δ1` instead, and corrects the
proof by `C' = C − v·G1`. The D-link is then one Schnorr equation on `D` whose response for `ms` is **Leg A's own**
`ŝ_ms`. This is the committed-input method of Crescent (method A1, `docs/leg-c-checks.md`). Before 2026-12-26 the
circuit opened a Jubjub commitment, and a cross-group proof (Leg C, 1,568 B) had to bridge two groups of different
order; that needed a range check in the circuit and an integer trick.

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
  W->>W: commit Leg A and D, hash once, answer
  W->>W: Leg B (Groth16), self-check, C' = C − v·G1
  W->>V: challengeId, package (Leg A, D-link, A, B, C', public values)
  end

  rect rgba(29, 78, 216, 0.10)
  Note over V,R: The verifier checks (§5.5)
  V->>V: Step 2 · use up the challenge
  V->>V: Step 3 · read the package strictly
  V->>V: Step 4 · my domain, Leg A, D-link
  V->>V: Step 5 · Leg B (Groth16 with D)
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

with VERIFIER_ID_SCOPE = daily, both also hold:   idScope = "daily",  day = today (UTC)
```

**Wallet, before proving anything** (`loginTarget`, which calls `loginDomain`, `loginDay` and `IdScopePins`):

```
own = the host of the HTTPS address the wallet is connected to
if the domain in the challenge ≠ own:                        stop, no proof
if daily:  today = the day on the WALLET's clock
           if day ≠ today:                                   stop, no proof
              (the neighbouring day is accepted within 5 minutes of midnight)
if this website got the other kind of ID before:             stop, no proof
store the kind of ID for this website (first login only)

permanent:  domainHash  = Poseidon(own, split into 31-byte pieces)
daily:      contextHash = Poseidon(TAG_DAILY, domainHash, day)
```

This check matters. Without it, `evil.example` could send a challenge that names `bank.example` and receive the
person's bank ID (G-12). Domains are first written in one standard form, so `BANK.example` and `bank.example.`
give the same ID.

The two daily checks matter for the same reason. Without the day check, a website could ask today for yesterday's ID
and link the two days. Without the stored kind, a website that gave daily IDs could ask once for the permanent ID and
link everything after it. Only the user can change the stored kind (`IdScopePins.reset`); a website cannot.

### 5.4 The wallet makes the proof

All of it is one call, `proveAuth(input, wallet)`, where `wallet = openCommittedProver(zkey, wasm, VK_SHA256_D1)`.

**Figure 8. What the wallet computes, in order.** It first fixes all random commitments, then hashes everything
once, and only then answers. For a daily ID, read `contextHash` wherever `domainHash` stands in this section.

```mermaid
flowchart TB
  S1["<b>1 · Public values</b><br/>sessionNonce ←$ Z_q<br/>P and Nf from ms"]
  S2["<b>2 · Commit, Leg A</b><br/>A', Ā, d, C1, C2"]
  S3["<b>3 · Commit, D-link</b><br/>v, ρ_v ←$ Z_q<br/>D, T_D"]
  S4["<b>4 · Transcript</b><br/>key pin, challenge, issuer key, domain,<br/>shown attributes, Leg A, D, T_D, P, Nf, sessionNonce"]
  C1["c = SHA512(transcript) mod q"]
  C2["ch = SHA256(tag ‖ transcript) mod q"]
  S5["<b>5 · Respond</b><br/>Leg A and the D-link answer c"]
  S6["<b>6 · Leg B</b><br/>Groth16 proof, public inputs<br/>P, Nf, ch, domainHash, sessionNonce, ms"]
  S7["<b>7 · Self-check</b><br/>verify the own Groth16 proof"]
  S8["<b>8 · Correct</b><br/>C' = C − v·G1, forget v"]
  S9(["send the package"])

  S1 --> S2 --> S3 --> S4
  S4 --> C1 --> S5 --> S9
  S4 --> C2 --> S6 --> S7 --> S8 --> S9

  classDef step fill:#ccfbf1,stroke:#0f766e,color:#1f2937
  classDef hash fill:#fef9c3,stroke:#a16207,color:#1f2937
  classDef legb fill:#ffedd5,stroke:#c2410c,color:#1f2937
  class S1,S2,S3,S5,S9 step
  class S4,C1,C2 hash
  class S6,S7,S8 legb
```

**1 · Public values**

```
sessionNonce ←$ Z_q
P  = Poseidon(ms, sessionNonce, domainHash)
Nf = Poseidon(ms, domainHash)
```

**2 · Leg A, commit** (`proveHiddenCommit`). `B = g1 + s·h0 + ms·h1 + Σ m_i·h(i+1)` as in §4.2. `H` is the set of hidden
messages (always contains 0, which is `ms`); `S` is the set of shown ones.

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

**3 · D-link, commit** (`proveAuth`). `IC_ms` and `δ1` come from the pinned key.

```
v, ρ_v ←$ Z_q                                  fresh at every call, never reused
D   = ms·IC_ms + v·δ1                          the committed public input of Leg B
T_D = ρ_ms·IC_ms + ρ_v·δ1                      uses the SAME nonce ρ_ms as Leg A
```

**4 · Transcript and the two challenges** (`authTranscript`). The transcript contains, in this order:

| # | Field | Stops |
|---|---|---|
| 1 | `"HALP_AUTH_V4"` | mixing protocol versions |
| 2 | `VK_SHA256_D1` (32 bytes) | a proof made under another Groth16 key or another δ1 |
| 3 | purpose: `HALP_LOGIN` or `HALP_SELF_REVOKE` | using a login proof to ban, or the reverse |
| 4 | `challengeId` and `challenge` | replaying an old login |
| 5 | issuer public key `w` | swapping the issuer |
| 6 | `domainHash` (daily: `contextHash`) | using a proof at another website, on another day, or for the other kind of ID |
| 7 | shown attributes: index and value | changing a shown attribute |
| 8 | Leg A: `A', Ā, d, C1, C2` | mixing in another Leg A |
| 9 | `D`, `T_D` | mixing in another `D` or link |
| 10 | `P`, `Nf`, `sessionNonce` | changing the IDs |

Every field has a fixed length or a length prefix, so two different logins cannot give the same bytes.

```
c   = SHA512(transcript) mod q                                answered by Leg A and the D-link
ch  = SHA256("HALP_SNARK_BIND_V2" ‖ transcript) mod q         public input `challenge` of Leg B
```

**5 · Respond** (`proveHiddenFinish`, then the D-link)

```
Leg A (mod q):   ê  = n_e + c·e        r̂2 = n_2 + c·r2      r̂3 = n_3 + c·r3
                 ŝ  = n_s + c·s̃        m̂_i = ρ_i + c·m_i    for every i in H
                 ŝ_ms = m̂_0 = ρ_ms + c·ms
D-link (mod q):  z_v = ρ_v + c·v
```

`ŝ_ms` answers both Leg A and the D-link: same group, same field, same challenge, so no integer trick is needed.
After answering, Leg A's nonces are deleted. Answering two challenges with the same nonces would reveal `ms`, so
the code refuses to do it (G-10). A retry is a new call, with a new Leg A commitment and new `v`, `ρ_v`.

**6 · Leg B.** Witness and Groth16 proof `(A, B, C)` for the statement of §2.4, with public inputs
`[P, Nf, ch, domainHash, sessionNonce, ms]`. snarkjs's `publicSignals` hold `ms`; they are wiped before
`proveAuth` returns, and so is the witness. An error from witness generation is replaced by a message without
values.

**7 · Self-check** (`openPinnedProver`, inside `openCommittedProver`). The wallet verifies its own Groth16 proof with the pinned key before it
uses it. This stops a manipulated proving key from hiding a tracking tag in the proof (G-15).

**8 · Correct the proof.** `C' = C − v·G1`, then `v` is deleted. `C` is never sent.

**The message to the verifier:**

```
{
  challengeId,
  package: {                                   built by toWire(): a fixed list of public fields
    v: 2, challengeId, purpose,
    legA: { A', Ā, d, C1, C2, ê, r̂2, r̂3, ŝ, m̂_i (hidden), revealedIdx, L },
    D, TD, zv,                                 the D-link
    A, B, Cp,                                  Leg B with C' = C − v·G1
    pseudonym, nullifier, domainHash, sessionNonce,
    revealedScalars
  }
}
```

`revealedScalars` holds the shown attributes as numbers `m_i`, not as readable text (§10, item 6). There is no
`proof` or `publicSignals` field any more; a request that carries `publicSignals` is refused (400).

`ms`, `v`, `ρ_v`, all nonces, the uncorrected `C` and snarkjs's `publicSignals` are **not** in it. `C` must never
be sent: `C − C' = v·G1` gives `v`, and then `D − v·δ1 = ms·IC_ms` is the same at every site (the role `r` and
`C_bj − r·H_J` had before, G-6). The `ms` search of `test/ms-leak.test.mjs` checks the request body, the binary
package, logs, errors and return values for every encoding of `ms`, with positive controls.

### 5.5 The verifier checks the proof

`verifyLoginRequest()` in `auth-checks.ts` runs steps 2–6. Any failure stops the login.

**Figure 9. The verifier's decisions.** The cheap checks and the single-use challenge come first.

```mermaid
flowchart LR
  IN(["request"]) --> Q2["<b>Step 2</b><br/>challenge known<br/>and not expired?<br/>Delete it at once"]
  Q2 -- "ok" --> Q3["<b>Step 3</b><br/>package well formed?<br/>no publicSignals?<br/>right challengeId, purpose?<br/>sessionNonce new?"]
  Q3 -- "ok" --> Q4["<b>Step 4</b><br/>domain (and day) right?<br/>Leg A valid?<br/>D-link valid?"]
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
  F4(["after step 4"]) --> Q5["<b>Step 5</b><br/>Groth16 with D<br/>valid?"]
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

**At start (not per login): the key.** `SnarkVerifier` loads `verification_key_with_delta1.json` and refuses to
start unless all of these hold (`groth16-committed.loadVerifierKey`):

```
vkHash(key file)  = VK_SHA256_D1 from the configuration          (VK_SHA256 alone is refused)
γ2 = g2                                                            the method needs it
δ1 a valid, non-zero point of the order-q subgroup, and pair(δ1, g2) = pair(g1, δ2)
IC_ms = IC_6 ≠ 0
6 public inputs, BLS12-381
```

**Step 2 · Use up the challenge.** Find the stored record by `challengeId` and delete it **before** any other work, so
one challenge can never be used twice. Check that the record is for this verifier's domain and for the kind of ID it
is configured for (a daily record must hold a valid day). Otherwise 401.

**Step 3 · Read the package strictly** (`parseAuthPackage`). The request is exactly `{challengeId, package}`; a request
with `publicSignals` or any other field is refused with 400. The package has exactly the expected fields, version 2,
every scalar and public value below q, and all points valid in the prime-order subgroups. It must name this
`challengeId` and the expected purpose. The `sessionNonce` must not have been used in the last 10 minutes (an extra
safety net).

**Step 4 · My domain, Leg A, the D-link** (`verifyLogin`). The verifier uses its **own** challenge record, its **own**
domain, its **own** list of issuer keys and its **own** key pin.

```
domainHash in the package  = Poseidon(my domain)                          permanent
                           = Poseidon(TAG_DAILY, Poseidon(my domain), day of MY challenge record)     daily
Leg A does not reveal index 0 (ms)
recompute the transcript with my VK_SHA256_D1 → c, ch

Leg A   A' ≠ 0
        pair(A', w) = pair(Ā, g2)                                       signed by this issuer
        −ê·A' + r̂2·h0  =  C1 + c·(Ā − d)
        r̂3·d − ŝ·h0 − Σ_{i in H} m̂_i·h(i+1)  =  C2 + c·(g1 + Σ_{i in S} m_i·h(i+1))
        ŝ_ms = m̂_0

D-link  ŝ_ms·IC_ms + z_v·δ1  =  T_D + c·D                               link 1, to Leg A
```

The day comes from the challenge record, not from the clock: a challenge made at 23:59:58 and answered at 00:00:03 is
checked for the old day, the day the wallet proved for.

**Step 5 · Leg B** (`groth16VerifyCommitted`). The verifier builds the five public values itself:
`x = [P, Nf, ch, domainHash, sessionNonce]`, with its own `ch` and its own `domainHash`; nothing comes from a list
the client sent. Then, with the term of `ms` replaced by `D`:

```
pair(A, B)  =  pair(α1, β2) · pair(IC_0 + Σ_{i=1..5} x_i·IC_i + D, γ2) · pair(C', δ2)        link 2, γ2 = g2
```

It is valid because `pair(v·δ1, g2) = pair(v·G1, δ2)`: the `v·δ1` inside `D` is paid for by the `v·G1` taken out
of `C`.

**Step 6 · Ban list.** Ask the registry `POST /nullifiers/check {nullifier, domainHash}`. `Nf` is taken from the
**verified** package. The answer must be exactly `true` or `false`. If the registry is down, slow (over 2 s) or
unclear, the login is refused with 503. For a daily ID the verifier looks in its **own** list for that day instead
(`daily-bans.ts`) and does not contact the registry; no answer is again 503.

**Step 7 · Session (not connected yet).** Record the session and return a signed token (JWT, 15 minutes).

### 5.6 What the verifier sees, and what can be linked

| Item | Same at the next login? | Can link logins? |
|---|---|---|
| Leg A proof | No, new randomness each time | No |
| `D`, `T_D`, `z_v` | No, new `v` and `ρ_v` each time; `D` is perfectly hiding | No |
| Groth16 proof `(A, B, C')` | No, new randomness each time | No |
| `P`, `sessionNonce`, `challengeId` | No | No |
| **`Nf`** (permanent) | **Yes, at the same website** | **Within one website only.** This is intended: it is the account and the ban key |
| **`Nf_day`** (daily) | **Yes, at the same website on the same day.** No on another day | **Within one website and one day only.** This is intended: it is what a daily limit counts |
| Shown attributes | Yes | As much as their values do. A shown name links; a shown country hardly does |

**What daily IDs do not hide.** They change one value, the ID. A website can still link two days by the IP address,
cookies or a browser fingerprint, the time of the visits, or shown attributes. Within five minutes of midnight an honest
wallet accepts both neighbouring days, so a website can get two days' IDs in one sitting and link those two days. The
wallet trusts its own clock: whoever can set it can choose the day. The stored kind of ID is local to one wallet. And a
website that owns two domains can ask for a permanent ID at one and a daily ID at the other, and link them in one
browser session, as with any two domains it owns.

### 5.7 Attack → the check that stops it

Each line has a test. "e2e" means a rejection case in `wallet-sdk/e2e-halp.mjs` (22 cases, and 9 more for daily IDs).

| Attack | Stopped by | Test |
|---|---|---|
| Use someone else's credential proof with my own ID | Links 1 and 2, one transcript | e2e `spliceLegA`, `spliceLink`, `foreignDRejected`; `committed-groth16` (splices) |
| Combine a package with another session's Groth16 proof | `ch` and `D` are fixed by this transcript | e2e `foreignGroth16Rejected` |
| Change a public value | It is in the transcript and a Groth16 public input | e2e `publicValueTamper` |
| Replay an old login | Single-use challenge inside `c` and `ch` | e2e `replayUnderNewChallengeRejected`; `challenge-binding` |
| Pick a false domain to get a new ID (escape a ban) | The verifier uses its own `domainHash` | e2e `wrongDomainRejected`, `forgedDomainSnarkRejected`, `forgedDomainTranscriptRejected`; `domainhash-forgery` |
| One site asks for another site's ID | The wallet uses the host it is connected to | `domain-origin` |
| Send `Nf + q` instead of `Nf` | Every value must be < q | e2e `nullifierPlusQRejected` |
| Use a login proof to ban, or the reverse | Purpose in the transcript | e2e `purposeMismatchRejected` |
| Bring a credential from an unknown issuer | Pinned issuer keys | e2e `wrongIssuerKeyRejected` |
| Prove the circuit for another `ms` than the credential's (a fresh `ms'`, or `ms + ℓ_J`, the old Leg C alias), to get a second `Nf` | The D-link: `D` must open to Leg A's `ms` | e2e `aliasedMsRejected` (with the controls `aliasCircuitAccepts`, `aliasYieldsNewNullifier`); `committed-groth16`, `circuit-bounds` |
| Give the website a wrong δ1 (for example δ1 = `IC_ms`), so that a `D` for one `ms` passes with a proof for another | Pinned `VK_SHA256_D1` and the δ1 checks | e2e `wrongDelta1Refused` (with a positive control: the forgery passes a key taken on trust); `committed-groth16` |
| Swap the proving or verification key | Pinned `VK_SHA256_D1` (zkey, vk and δ1) | e2e `unpinnedKeysRefused`, `malformedZkeyRefused`; `vk-pin`, `export-keys-verify` |
| Hide a tracking tag in the proving key | Self-check of every proof | e2e `taggingZkeyRefused`; `zkey-query-tamper` |
| A wallet sends `C` instead of `C'` (leaks `v`, hence a static tag) | The honest wallet never does; such a login also fails | e2e `cInsteadOfCPrimeRejected`; `ms-leak` |
| A message carries `ms` (as a field, an attribute or `publicSignals`) | Strict parser; `ms` never revealed | e2e `msInMessageRefused`, `publicSignalsInRequestRefused`; `ms-leak`, `wire-format` |
| Log in although banned | Step 6 | `ban-check`; daily: `daily-login`, e2e `dailyBanExpires` |
| Daily: show the ID of another day (to escape a limit or a ban) | The verifier computes `contextHash` from its own challenge record | e2e `wrongDayRejected`; `daily-login` |
| Daily: show a permanent ID at a daily website, or the reverse | The same check | e2e `permanentIdAtDailyVerifierRejected`, `dailyIdAtPermanentVerifierRejected` |
| Daily: a website asks for the ID of yesterday or tomorrow, to link days | The wallet takes the day from its own clock | e2e `walletRefusesAnotherDay`; `daily-ids` (control: without the check the IDs of two days are linked) |
| Daily: a website that gave daily IDs asks for the permanent ID, or the reverse | The wallet stores the first kind per website | e2e `permanentAfterDailyRefused`, `dailyAfterPermanentRefused`; `daily-ids` |
| Daily: name a domain whose `domainHash` equals some `contextHash` | `TAG_DAILY` is no possible domain piece | `daily-ids` (group 3) |

### 5.8 Security notes

**Why a valid login means one `ms` in the credential and in `Nf`** (argued in `docs/leg-c-checks.md` §5; not a
written proof):

1. Rewinding the Fiat–Shamir challenge gives two accepting logins with `c ≠ c'`. Leg A's special soundness gives the
   signed message 0, `m_0`, with `ŝ_ms = ρ_ms + c·m_0`; BBS+ unforgeability says `m_0` was really signed.
2. The D-link uses **the same** `ŝ_ms` and `c`, so `D = m_0·IC_ms + v·δ1`. A second opening of `D` would give the
   discrete log of δ1 to the base `IC_ms`. This step needs the **real** δ1: a website that takes δ1' = `IC_ms` on
   trust accepts a login whose `D` and Groth16 proof hold different secrets (e2e `wrongDelta1Refused`).
3. With `γ2 = g2`, `(A, B, C' + v·G1)` is an ordinary Groth16 proof for the public inputs `[P, Nf, ch, dh, nonce, m_0]`,
   so Groth16 knowledge soundness gives `P = Poseidon(m_0, nonce, dh)` and `Nf = Poseidon(m_0, dh)`.
4. `ch` is a hash of this transcript, so a Groth16 proof from another session does not verify here.

Open points of this argument (`docs/leg-c-checks.md` §5): it is not a written commit-and-prove proof (Groth16 is not
simulation-extractable), the claim that `γ = 1` keeps Groth16 secure is taken from Crescent's citation, and the
committed-input verify code (about 25 lines next to snarkjs's verify) has had no outside review.

**No range check, one field.** Leg C needed `Num2Bits(129)` in the circuit and the condition `2^251 + 2^145 < ℓ_J`,
because it compared numbers in groups of different order (G-7: Leg C alone was only 2^-8 sound). Since A1 every
equation is mod q, so `ms + ℓ_J` is simply another number that the D-link refuses, and `ms + q` is the same number
(the circuit reduces it; same `Nf`).

**Nonce sharing (audited 2026-12-07; table updated for A1 on 2026-12-26).** A nonce is shared only between equations that answer the
**same** challenge:

| Shared nonce | Equations | Challenge | Shared response |
|---|---|---|---|
| `ρ_ms` | Leg A (`C2`) and the D-link (`T_D`) | `c` | `ŝ_ms` (mod q) |

Every other nonce, `ρ_v` included, is used exactly once, and `v`, `ρ_v` are fresh at every call.
`wallet-sdk/test/nonce-reuse-extraction.test.ts` runs 52 logins, tries 845 relations between them and must recover
nothing. Its positive controls reuse a nonce on purpose and must recover `ms` or a static tag: `ρ_v = ρ_ms`,
`ρ_ms` reused, `(v, ρ_v)` reused.

**The proving key cannot break privacy**, no matter who ran the Groth16 setup, if the wallet proves only through
`openCommittedProver`. It checks:

* once: two independent readers of the zkey give the same δ1; the vk with δ1 matches `VK_SHA256_D1`; δ1 and δ2 are well
  formed (`assertZkeyWellFormed`); the committed-input key checks of §5.5;
* for every proof: `groth16.verify` with the pinned key (`openPinnedProver`). A proof that fails is never used (G-15).
  Without this, a manipulated key could put a tag such as `e(E, δ2)^(ms + const)` into every proof, the same at every
  website (`test/zkey-query-tamper.test.mjs` builds one on an internal wire of the circuit).

**Why `D` and the proof reveal nothing about `ms`.** δ1 ≠ 0 in a group of prime order, so for a uniform `v` the point
`v·δ1`, and with it `D`, is uniform: perfectly hiding, for any δ1 that passes the checks. `z_v` is uniform, `T_D` is
fixed by the check equation, and `ŝ_ms` is part of Leg A, which is zero-knowledge for hidden messages. In the Groth16
part, `A` and `B` are uniform (δ1, δ2 ≠ 0), and `C'` is then fixed by the verification equation from `A`, `B`, `D` and
the public values other than `ms`.

### 5.9 What a quantum computer could and could not do

Full wording and conditions: [docs/pq-claim.md](docs/pq-claim.md). This is the text the paper should follow.

**Figure 10. Recorded today, attacked later.**

```mermaid
flowchart LR
  REC(["recorded logins"]) --> QC["later:<br/>quantum computer"]
  QC --> A1["Leg A, D, T_D, z_v,<br/>Groth16 proof A, B, C'"]
  QC --> A2["Nf and P<br/>(Poseidon hashes)"]
  A1 --> R1["contain no usable<br/>information about ms"]
  A2 --> R2["must search for ms:<br/>about 2^127 steps for<br/>one chosen person"]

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
| `D`, `T_D`, `z_v` | `D` is a commitment with uniform `v`; `z_v` is masked by a uniform `ρ_v` mod q | Hidden, even with unlimited computing power |
| Groth16 proof `(A, B, C')` | Zero-knowledge, if the key is well formed and the proof verifies | Hidden, even with unlimited computing power |
| `Nf`, `P` | Poseidon hash of `ms` | Computational: search over `ms`, see below |

Since A1 there is no statistical leak from a masked integer (Leg C's `z_i` leaked about 2^-103 per login).
"Hidden, even with unlimited computing power" is true up to a negligible statistical error (about 2^-128 from
drawing random numbers as 48 bytes mod q).

**How to state the cost of the search.** With a full-size `ms` (uniform mod q, new secrets since 2026-12-26): for
**one chosen** person about 2^127 Poseidon evaluations (Grover's algorithm); to find **any one** of T people at the
same website about √(q / T), so about 2^112 for T = 2^30. A secret stored under the old 128-bit rule keeps about 2^64
(and about 2^49 for one of 2^30) until the holder is re-issued with a new secret. Do not write "2^127 for every
holder at once".

| Property | Against quantum computers? |
|---|---|
| Two websites cannot link a person | **Yes, computationally**, for any number of websites. It assumes that Poseidon is a safe hash against quantum computers; there is no published analysis of that |
| Nobody can forge a login or a credential | **No.** A large quantum computer breaks BBS+, Groth16 and the commitments |
| Bans hold | **No** against such a forger. They hold at login time against today's attackers |

Forgery needs a quantum computer **at login time**, so the system can change its algorithms before then. Linking
attacks work on old records, which cannot be changed afterwards. That is the reason to protect privacy first.

### 5.10 Cost of one login

Medians of 15 runs after one warm-up, on an i5-1235U, JavaScript (noble) and WebAssembly (snarkjs), measured
2026-12-26 (`scratch/a1-migration/after/bench/bench-nym/halp-{one-core,all-cores}/bench-results.json`). In brackets:
the fastest and slowest run (nearest-rank p05–p95 of 15).

| Step | One core | 12 snarkjs threads |
|---|---|---|
| Wallet: Leg A and the D-link | 93 ms | 91 ms |
| Wallet: circuit witness | 32 ms | 22 ms |
| Wallet: Groth16 proof | 399 ms | 91 ms |
| Wallet: self-check (G-15) | 21 ms | 10 ms |
| **Wallet, total** | **544 ms** [525–595] | **215 ms** [211–242] |
| Website: parse | 10.5 ms | 11.3 ms |
| Website: Leg A and the D-link | 70 ms | 70 ms |
| Website: Groth16 (committed input) | 10.5 ms | 9.8 ms |
| **Website, total** (without parse) | **81 ms** [78–105] | 80 ms |
| Issuance, both sides (once per credential) | 122 ms | 123 ms |

Login size: **1,136 B** in binary (Leg A 656, Groth16 192, link 128, five public values 160), 2,653 B as sent
(JSON). Proving key 786 KB (5.2 MB before A1). Network time and the ban lookup are not included. None of these
numbers depends on how many websites the person uses.

**A login with a daily ID costs the same** (2026-12-26, 15 runs, alternating with permanent logins;
`scratch/daily-ids/measure/`): wallet 556 ms [541–575] against 551 ms [539–569] on one core, 222 ms against 226 ms with
12 threads; website 84 ms against 89 ms; the same 1,136 B. The extra Poseidon call adds about 2 ms in the wallet before
the proof and 0.4 ms at the website.

Before A1, the same machine on the same day (`scratch/a1-migration/baseline/bench/bench-nym/`): wallet 1,784 ms
[1,750–1,840] on one core and 497 ms with 12 threads, website 112 ms, login 2,640 B in binary / 3,841 B as JSON.
Against CFRG per-verifier pseudonyms with MSM, HALP now proves faster from N ≈ 991 websites (one core; before:
not up to 1,000), verifies faster from N ≈ 90 (before 188), and sends less from N ≈ 14 in binary (before 63)
(`scratch/a1-migration/after/bench/bench-nym/RESULTS.md`; `docs/a1-migration.md` §4).

---

## 6. Revocation — banning an account

A ban is an entry `Nf` in the ban list of **one** website. It does not affect the person at other websites.

At a website with **daily IDs** a ban is an entry `Nf_day` for one day, in the website's own list, and it ends with the
day (§6.3). §6.1 applies to both kinds; Figure 11 and the signed write are for permanent IDs.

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

**Bans on daily IDs** (`verifier-service/src/services/daily-bans.ts`). The registry is not involved.

| Step | What happens |
|---|---|
| Ban | `(day, contextHash, Nf_day)` is written to `HALP_DATA_DIR/daily-bans-<day>.jsonl` (fsync) before the answer. By `nullifier`: today's list (nobody can see which day an ID is from, so an ID copied yesterday is not stopped by this). By `pseudonym`: the list of the day that login belongs to. Self-revoke: the day of its challenge |
| Answer | 200 with `banEndsAt` and a note that the ban lasts until the end of the day (UTC). If that day is already over: 409, nothing revoked. If it cannot be written: 502 |
| Login | Step 6 looks up `(contextHash, Nf_day)` in the list of the challenge's day |
| Restart | The files are read again. A damaged file stops the service |
| End | A day's file is deleted 10 minutes after the day ends (two challenge lifetimes, because a challenge made just before midnight can still be answered after it) |

### 6.4 Limits to state in the paper

- **A new credential escapes the ban**, because it has a new `ms`. Only the issuer's one-credential rule and the
  waiting time slow this down (R-2, §8).
- **The registry sees every login** as `(Nf, domainHash, time)`. If all websites share one registry, it can compare
  login times.
- **Only the website can ban.** There is no ban across all websites: a value that is the same everywhere would itself
  link people. The issuer cannot revoke or expire a credential yet.
- **A daily ban lasts one day at most.** The next day the same person has a new ID and the website cannot tell. A
  website that must keep someone out needs permanent IDs.
- **Changing the kind of ID drops the bans.** After a change from permanent to daily, or back, old bans are for IDs that
  nobody shows any more. Wallets that already logged in also refuse the other kind until their user resets it. Choose
  once, before the first login.

---

## 7. Module map

| Concern | Module | Notes |
|---|---|---|
| BBS+ (Leg A, blind signing) | `wallet-sdk/src/bbs-noble.ts` | hand-rolled on `@noble/curves`; `proveHiddenCommit` returns Leg A's ms-nonce `ρ_ms` for the D-link |
| Issuance protocol | `wallet-sdk/src/blind-issuance.ts` | |
| Committed-input Groth16 (Leg B's verify, key checks) | `wallet-sdk/src/groth16-committed.ts` (exported as `Groth16Committed`) | `openCommittedProver` (wallet), `loadVerifierKey` (website), `groth16VerifyCommitted`, `vkWithDelta1`, `delta1ViaSnarkjs`, `PUBLIC_INPUT_ORDER` |
| Login orchestration: Leg A, D-link, Leg B | `wallet-sdk/src/auth-orchestrator.ts` | `proveAuth` does all of it, Groth16 included |
| CFRG drafts (**not used by the HALP login**) | `wallet-sdk/src/bbs-cfrg.ts` (BBS -15), `bbs-cfrg-blind.ts` (Blind BBS -05), `bbs-pseudonym.ts` (per-verifier pseudonyms -05) | the baseline of `bench-nym.mjs`, and the base for moving Leg A to the standard (§10). Not exported from `index.ts` |
| VC → BBS+ messages | `wallet-sdk/src/bbs-proof-utils.ts` (`credentialToMessages`) | |
| Poseidon / nullifier / domain | `wallet-sdk/src/poseidon-hash.ts`, `nullifier-manager.ts`, `domain.ts` | `domainHash(domain)` is the one domain hash (not `hashString`, which leaves domains of 31 bytes or less unhashed) |
| Daily IDs, wallet side | `wallet-sdk/src/id-scope.ts` (`loginTarget`, `IdScopePins`), `domain.ts` (`utcDay`, `loginDay`), `poseidon-hash.ts` (`contextHash`, `scopeHash`, `TAG_DAILY`) | `loginTarget` is what a wallet calls before `proveAuth`, for both kinds of ID |
| Daily IDs, verifier side | `verifier-service/src/services/{daily-bans,verifier-domain,challenge-manager}.ts` | bans per day; `VERIFIER_ID_SCOPE`; type and day in the challenge record |
| Master secret | `wallet-sdk/src/master-secret-manager.ts`, `crypto-utils.ts` (`randomMasterSecret`, `MS_BITS_FULL = 255`, `MS_BITS_LEGACY = 128`) | keychain KEK, AAD, v1 migration, scrypt export/import, injectable `KeyStore` (G-3); storage rule by `msBits` |
| Wire format | `wallet-sdk/src/auth-orchestrator.ts` (`toWire`, `parseAuthPackage`, `binarySize`) | explicit field list, version 2; strict parser (G-6): no `publicSignals`, `masterSecret` or `C` field |
| Groth16 key at the verifier | `verifier-service/src/services/snark-verifier.ts` | loads `verification_key_with_delta1.json`, requires `VK_SHA256_D1`, runs `loadVerifierKey`; fails closed (G-13) |
| Circuit library | `circuits/vendor/circomlib-bls12381/` | circomlib 2.0.5 fork for BLS12-381: Poseidon over q, 255-bit `Num2Bits_strict` / `AliasCheck`, `CompConstant` over q, Jubjub `BabyAdd` / `BabyCheck`; `circomlib-2.0.5.diff` is the whole change. The login circuit uses only Poseidon |
| Setup, export, key checks | `circuits/scripts/trusted-setup.js`, `circuits/scripts/export-keys.js`, `wallet-sdk/src/vk-pin.ts` | dev-only setup labelled DEV-ONLY with `setup-provenance.json`; `verifyBuild` before any copy (δ1 read twice, writes `verification_key_with_delta1.json` and `VK_SHA256_D1`); `assertZkeyPinned`, `assertZkeyWellFormed`, `readZkeyDeltas`; `openPinnedProver` (G-15), used by `openCommittedProver`. Keys that are not BLS12-381 are refused |
| Login checks | `wallet-sdk/src/auth-orchestrator.ts` (`verifyLogin`, `validateLoginContext`, `snarkChallenge`, `fiatShamirChallenge`, `revealedPublics`, `PUBLIC_SIGNAL_ORDER`); `verifier-service/src/services/auth-checks.ts` | auth-checks: **`verifyLoginRequest`** (steps 2–6; refuses `publicSignals`), `loadTrustedIssuers`, `expectedDomainHash()`, shared nonce guard, fail-closed ban lookup (`registryBanCheck`) |
| Verifier config / secrets | `verifier-service/src/services/{verifier-domain,secrets}.ts` | `VERIFIER_DOMAIN`, `JWT_SECRET`, `ADMIN_API_KEY` (required, dev fallbacks random) |
| Session tokens | `verifier-service/src/services/jwt-manager.ts` | HS256 pinned, iss/aud, jti, 15-min exp (G-9) |
| Challenges | `verifier-service/src/services/challenge-manager.ts` | `sampleChallenge` (< q), `consume` (G-5) |
| Revocation registry | `registry-service/src/services/domain-registry.ts` | per-domain ban sets, signed writes, audit log, boot replay (G-1b, G-4) |
| Sessions, abuse detection | `verifier-service/src/services/{session-tracker,intrusion-detection,revocation-manager}.ts` | table `P → Nf` (24 h), rate limits, bans (§6) |
| Registry write auth | `wallet-sdk/src/registry-auth.ts`; verifier `services/registry-key.ts` | Ed25519 sign / verify, `canonicalNullifier` (shared) |
| Persistence | `wallet-sdk/src/storage.ts`; verifier `services/stores.ts`; wallet-service `src/credential-store.ts` | `JsonlLog`, `ChainedLog`, `openLog(HALP_DATA_DIR)` |
| Issuance policy | `issuer-service/src/services/issuance-policy.ts` | one live credential per HMAC'd identity, cool-down (R-2) |
| Test-only adversary | `wallet-sdk/test/lib/adversary.cjs` | `proveAuth` step by step with hooks (forced nonces, `C` instead of `C'`, other `ms` in `D` or the circuit, the δ1 forgery). Not under `src/`, not in `dist/` |

Removed on 2026-12-26 (A1): `crossgroup-bounded.ts` (Leg C), `crossgroup-eq-bits.ts` (its bit-decomposition baseline)
and `jubjub-noble.ts`.

**Remaining duplication (deliberate, low risk):**

| Item | Copies | Note |
|---|---|---|
| Poseidon | `wallet-sdk/src/poseidon-hash.ts` (@noble/curves Poseidon over q; constants from `circuits/scripts/gen-poseidon-constants.mjs`, also written to the vendored circomlib fork) | One implementation: `e2e-halp.mjs`, the tests and the benches call `PoseidonHash`, so they match the circuit (KATs: `test/poseidon-bls12381.test.mjs`). Until 2026-12-17 all of them used circomlibjs's BN254 Poseidon. |
| Circuit artifacts | `circuits/build/`, `wallet-sdk/circuits/`, `verifier-service/circuits/` (keys only) | byte-identical. The e2e test and the benches read wasm, zkey and keys from `circuits/build/`; `bench-verifier` reads the website's key from `verifier-service/circuits/` |
| Challenge endpoint | `POST /auth/challenge` and legacy `GET /auth/challenge` | drop GET when the wallet is wired |

---

## 8. Defects

Found and fixed problems, kept for the record. Rows keep the names and numbers of their time (for example BN254, Baby
JubJub, the ban tree), so **do not copy protocol details from this table**.

Remediation plan, scores and implementation log: [docs/defect-remediation-plan.md](docs/defect-remediation-plan.md).
Phase 1 reproductions (against commit `1d08511`): `wallet-sdk/test/investigation/phase1-defects.mjs`
(historical: it loads `babyjub-noble` and the Leg C modules, removed since, so it runs only at that commit).

| # | Where | Problem / status |
|---|---|---|
| ~~G-1~~ **fixed 2026-12-07** | `registry-service` | Anyone who saw a nullifier could ban that user (unauthenticated register, one global tree); spellings of one value became separate leaves. **Fix:** G-1a keys by value (`canonicalNullifier`, (0, 2^252)); G-1b one tree per domainHash, writes Ed25519-signed by the key configured for that domain (403 / 401 otherwise, ±60 s, nonce once), hash-chained audit log; the verifier signs with `VERIFIER_REGISTRY_KEY` and reads only its own domain's root. No circuit change. Tests: `test/registry-domains.test.mjs`, `test/self-revoke.test.mjs`; live cross-process check |
| ~~G-2~~ **fixed 2026-12-07** | `verifier-service/src/routes/revocation.ts` | Self-revoke banned **any** nullifier with no proof; the admin key defaulted to `halp-admin-dev-key` and was compared with `!==`; both routes answered success when the registry write failed. **Fix:** self-revoke takes a fresh proof with purpose `self-revoke` and runs `verifyLoginRequest()` (pinned `ISSUER_PUBLIC_KEYS`, challenge consumed first), revoking the nullifier from the verified signals; `ADMIN_API_KEY` required ≥ 32 bytes, constant-time compare, no default; 502 when the registry write fails. Tests: `test/self-revoke.test.mjs`, `test/verifier-secrets.test.mjs` |
| ~~G-3~~ **fixed 2026-12-07** | `wallet-sdk/src/master-secret-manager.ts` | The KEK was SHA256 of a constant string (PoC decrypted the keychain blob); keytar fell back to memory silently. **Fix:** random 32-byte KEK in the keychain, AES-256-GCM with DID+metadata AAD, v1 blobs migrated, fail closed without keytar (dev: memory + warning), scrypt passphrase export/import. No new dependency. Test: `test/master-secret.test.ts` |
| ~~G-4~~ **fixed 2026-12-07** | all services | A registry restart lifted every ban (PoC); verifier, wallet state vanished. **Fix:** append-only JSONL logs in `HALP_DATA_DIR` (fsync, 0600, corrupt → refuse, torn tail cut, audit log hash-chained), replayed at boot: registry (roots re-checked), verifier challenges / nonces / sessions / revocations, wallet credentials, issuer policy; every service refuses to start without `HALP_DATA_DIR` outside development. Not persisted: the issuer request queue and BBS+ key (Stage 5). Tests: `test/restart-persistence.test.mjs`, `test/registry-domains.test.mjs` |
| ~~G-5~~ **fixed 2026-12-07** | `auth-orchestrator.ts`, `challenge-manager.ts`, `auth-checks.ts` | A captured login replayed under a new challenge on another instance / after a restart (PoC); the challenge was sampled mod r_BLS. **Fix:** required `LoginContext` (challengeId, challenge, registryRoot, purpose) + issuer pk in the `HALP_AUTH_V2` transcript; SNARK `challenge` = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p; challenges rejection-sampled < p_BN254 and consumed before any check; `verifyLoginRequest()`. No circuit change. Tests: `test/login-context.test.ts`, `test/challenge-binding.test.mjs`, 4 e2e rejection cases. *Since 2026-12-17:* mod q and < q (BLS12-381) *2026-12-23:* `HALP_AUTH_V3`, no registry root in the context. *2026-12-26 (A1):* `HALP_AUTH_V4`, which adds `VK_SHA256_D1`, `D` and `T_D` in place of Leg C's commitment; the circuit's `challenge` is public input 3 of 6. |
| ~~G-6~~ **fixed 2026-12-07** | `auth-orchestrator.ts` | `AuthPackage.blindingFactorHex` was serialized; with `r`, `C_bj − r·H = ms·G_bj` linked every login across domains (PoC). **Fix:** field removed, `r` in module-private prover state; `toWire()` / strict `parseAuthPackage()`. Test: `test/wire-format.test.ts`. *2026-12-26 (A1):* `r` and `C_bj` no longer exist; the same rule now covers `v` (`C − C' = v·G1`): `C` and `v` are never sent (`test/ms-leak.test.mjs`, e2e `cInsteadOfCPrimeRejected`) |
| ~~G-7~~ **fixed 2026-12-07** (doc) | `crossgroup-bounded.ts` docstring | Claimed 2^-120; the rational-witness attack succeeds with ≈ 2^-8. **Fix:** docstring states the attack and that system soundness rests on the circuit's `Num2Bits(129)`. Test: `test/circuit-bounds.test.mjs` (ms = 2^129 and ℓ_bj + 5 rejected). **PQ plan 1a (2026-12-09):** `verifyAuth` now fails closed without the SNARK commitment, and λs = 105 is justified by the circuit-bound condition (§5.8). Test: `test/legc-rational-witness.test.mjs`. *Since 2026-12-17:* Jubjub, λs = 106, aliases shifted by ℓ_J. **Closed by removal 2026-12-26 (A1):** Leg C, `C_bj` and `Num2Bits(129)` are gone; Leg A and the circuit share the field q, and the D-link refuses an `ms` other than the credential's (e2e `aliasedMsRejected`). `legc-rational-witness` retired (`docs/a1-migration.md`) |
| ~~G-8~~ **fixed 2026-12-07** | `challenge-manager.ts`, `auth-challenge.ts` | Registry down → a SHA256 placeholder root (not a Poseidon root, ≥ p) was issued; availability, not a bypass. **Fix:** no valid root (2 s timeout, 64 hex < p) → `RegistryUnavailableError` → **503 + Retry-After**. A cached signed root is a policy option (plan Q4). Test: `test/registry-root-failclosed.test.mjs`. *Since 2026-12-17:* 64 hex < q *2026-12-23:* a challenge no longer needs the registry; the same fail-closed rule now applies to the ban lookup (503). Test: `test/ban-check.test.mjs` |
| ~~G-9~~ **fixed 2026-12-07** | `jwt-manager.ts`, `secrets.ts` | `JWT_SECRET` defaulted to `dev-secret` (PoC forged a token). **Fix:** required ≥ 32 bytes (placeholders refused; dev → random per process), HS256 pinned, `iss`/`aud` = VERIFIER_DOMAIN, `jti`, 15-min `exp`. Test: `test/verifier-secrets.test.mjs` |
| ~~G-10~~ **fixed 2026-12-07** | `bbs-noble.ts`, `crossgroup-bounded.ts`, `crossgroup-eq-bits.ts` | Finishing one commit state twice leaked `ms` (PoC, both legs). **Fix:** finish marks the state finished, drops the nonces, and a second finish throws. Test: `test/single-use-state.test.ts`. *2026-12-26 (A1):* the crossgroup modules are removed; the D-link's `v`, `ρ_v` are fresh at every `proveAuth` call, and a retry is a new call |
| ~~G-11~~ **fixed 2026-12-07** | `circuits/halp-auth.circom`, verifier | `domainHash` was a **private** circuit input, and no verifier compared it with its own domain. A banned holder picked `d_fake`, got a nullifier not in the tree, and logged in: a PoC with the real registry tree and the verifier's vk accepted 3/3 forged logins. Each `d_fake` was also a fresh Sybil identity on the same domain. **Fix:** `domainHash` is public input 6 (in place of `bbsFingerprint`); `verifyLogin` rejects if the transcript or public `domainHash` ≠ `PoseidonHash.domainHash(own domain)`, and checks that P, Nf, nonce, C_bj and the SNARK challenge equal the package. Regression tests: `test/domainhash-forgery.test.mjs`, `test/domain-binding.test.ts`, and 4 new e2e rejection cases. Needs a new zkey (single-party dev setup, §3) Only meaningful together with G-12: the verifier's expected domain must be its own configured one |
| ~~G-12~~ **fixed in code 2026-12-07; HTTP wiring pending (Stage 6)** | wallet UI/SDK, `auth-challenge.ts`, `challenge-manager.ts`, Stage 6 step list | The login domain was a free string chosen by the client: the wallet UI had a domain text box independent of the verifier URL, POST `/auth/challenge` copied `domain` from the body, legacy GET used `'default'` for everyone, and the Stage 6 steps took the expected domain from the stored (client) challenge. Nothing was canonicalized. A PoC with the real ChallengeManager and registry showed: (S1) `evil.example` naming `bank.example` harvested the user's bank nullifier (cross-site link); (S2) with G-1 it banned the user at the bank; (S3) a banned user got fresh nullifiers at the real bank with `BANK.example` / `bank.example.` / `bank.example:443`, reopening G-11. **Fix (option A):** one `canonicalizeDomain` (`wallet-sdk/src/domain.ts`) used by the wallet, the verifier and `PoseidonHash.domainHash`; the wallet takes the domain from the verifier's https origin (`domainFromOrigin` / `loginDomain`, http only for loopback) and refuses a mismatching challenge; the verifier requires `VERIFIER_DOMAIN` (refuses to start without it unless `NODE_ENV=development`, then warns), issues challenges only for it, rejects other client domains with 400, and `expectedDomainHash()` takes no argument. Regression: `test/domain-origin.test.mjs`, `test/domain.test.ts`. **Still open until Stage 6:** wallet-service `/authenticate` must call `loginDomain`; `/proof/verify/hybrid` must run the steps (both 501). No verifier-signed challenge (option B): cross-device flows where the wallet cannot see the TLS origin are not supported |
| ~~G-13~~ **fixed 2026-12-07** | `verifier-service/src/services/snark-verifier.ts` | Found while fixing G-2: the vk path pointed at `src/circuits` / `dist/circuits`, which do not exist, so the verifier never loaded its key (every proof would have been rejected). Now `verifier-service/circuits/`. Covered by `test/self-revoke.test.mjs` |
| ~~G-14~~ **fixed 2026-12-23** | `registry-service/src/services/indexed-merkle-tree.ts` | Found in the 2026-12-23 review. Every unused tree slot held `Poseidon3(0,0,0)`, the hash of the leaf (low = 0, next = 0, idx = 0) that the circuit accepts as "end of the list" for any nullifier. A banned holder pointed the non-membership proof at an unused slot and got a **valid** Groth16 proof against the current root (PoC with the real registry tree and dev key). Only the verifier's registry lookup (step 6) stopped the login, so the SNARK did not enforce revocation. **Fix:** every empty node, leaf or subtree, is the field element 0; opening an empty slot needs a Poseidon3 preimage of 0. No circuit or key change. Side effect: the empty-tree root is now the all-zero-sibling root that `e2e-halp.mjs` and the circuit tests use. A registry audit log from before the fix cannot be replayed (refuse to start, as after the port). Test: `test/registry-empty-slot.test.mjs` (with a positive control: the same forgery verifies under the old encoding) *2026-12-23 (later):* the tree and this test were removed with the in-circuit ban proof |
| ~~G-15~~ **fixed 2026-12-23** | `wallet-sdk/src/vk-pin.ts`, `e2e-halp.mjs` | Found in the 2026-12-23 review. The prover's checks (`assertZkeyPinned`, `assertZkeyWellFormed`) cover the vk and δ, not the proving key's query sections. A key with the pinned vk whose L entry for `masterSecret` is shifted by a point E passes both; its proofs fail verification but carry e(E, δ2)^ms, computable from public data, so whoever supplies the zkey links every login across domains (PoC: same tag for one holder at two domains). `docs/pq-claim.md` condition 3 wrongly said δ ≠ 0 was enough. **Fix:** `openPinnedProver(zkey, pin)` runs both key checks once and verifies every proof under the pinned vk, never returning one that fails (≈ 11 ms per proof); e2e proves through it and adds the rejection case `taggingZkeyRefused`. Test: `test/zkey-query-tamper.test.mjs`. *2026-12-26 (A1):* `masterSecret` is a public input now, so the test shifts the L entry of an internal wire that depends on `ms` alone; `openCommittedProver` calls `openPinnedProver`. Still open: the Stage 6 wallet-service must use `openCommittedProver` |
| ~~R-1~~ **already fixed; pinned 2026-12-07** | `circuits/halp-auth.circom:329` | Review asked for a strict decomposition of the 252-bit nullifier: it already uses `Num2Bits_strict` (AliasCheck); `LessThan(252)` inputs are all < 2^252. A witness claiming `low252(H + p)` is rejected. No circuit change. Test: `test/circuit-bounds.test.mjs`. *2026-12-17:* on BLS12-381 it is the 255-bit `Num2Bits_strict` of the vendored circomlib fork (the stock 254-bit one rejects ≈ 55% of honest users there: every hash ≥ 2^254, ≈ 45%, and through its AliasCheck constant also those in (q − 1 − 2^254, 2^254), ≈ 10%), and the rejected alias is `low252(H + q)` *2026-12-23:* no longer applies; the circuit constrains `Nf` to the whole Poseidon output, and `Nf + q` is refused by the parser, `verifyLogin`, snarkjs and the registry |
| R-2 | issuance | **Mitigated (option 1, 2026-12-07); permanent fix specified, not built (2026-12-08).** A new credential means a fresh `ms` and fresh nullifiers. In force: one pending request and one live credential per vetted identity (HMAC-keyed), cool-down after revocation (409 / 429) — bans are rate-limited, not permanent. Test: `test/issuance-policy.test.mjs`. Permanent fix: identity-bound `ms` from a **threshold** OPRF (a single-issuer OPRF does not work: the issuer knows the identity), a new issuance circuit and key-holder services — spec `docs/r2-identity-bound-ms.md`; its central trade (`ms` only as secret as identity proofing at `t` key holders) needs your decision before building |
| R-3 | `snark-verifier.ts`, `export-keys.js`, `wallet-sdk/src/vk-pin.ts` | **Pinning fixed 2026-12-08; ceremony still to run.** The verifier loaded any vk on disk and the prover any zkey. Now `VK_SHA256` (canonical-JSON SHA-256) is required: the verifier refuses to start or verify on a missing or mismatched pin, `setVerificationKey` refuses unpinned keys, provers call `assertZkeyPinned` (e2e does; new rejection case `unpinnedKeysRefused`). Test: `test/vk-pin.test.mjs`. **Still open:** the zkey itself comes from a single-party phase 2 — run the multi-party ceremony (plan §5) with independent contributors, then publish and pin its new `VK_SHA256`. **PQ plan 1b (2026-12-09):** provers also call `assertZkeyWellFormed`, and `export-keys.js` verifies the build first (`verifyFromR1cs` included) and copies nothing on failure. New e2e case: `malformedZkeyRefused`. Tests: `test/vk-pin.test.mjs`, `test/export-keys-verify.test.mjs`. *2026-12-17:* the BLS12-381 key comes from a dev-only single-party phase 1 **and** phase 2 (`setup-provenance.json`, `devOnly: true`), so the ceremony now includes HALP's own phase 1; `export-keys.js` and `vk-pin.ts` refuse keys that are not BLS12-381. Test: `test/groth16-bls12381.test.mjs`. *2026-12-26 (A1):* the website pins `VK_SHA256_D1` (the vk with δ1; `VK_SHA256` alone is refused) and checks γ2 = g2, δ1 and IC_ms at load; the ceremony must also output δ1. Tests: `test/committed-groth16.test.mjs`, `test/vk-pin.test.mjs` |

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
#   committed-groth16 (A1: δ1, key checks, splices, δ1 forgery) · ms-leak (A1: ms search with positive controls)
#   ban-check (revocation) · challenge-binding (G-5) · circuit-bounds (G-7) · domainhash-forgery (G-11) · domain-origin (G-12)
#   registry-domains (G-1, G-4) · self-revoke (G-2, G-13) · verifier-secrets (G-9, admin key)
#   restart-persistence (G-4) · issuance-policy (R-2) · vk-pin (R-3, PQ 1b) · export-keys-verify (PQ 1b)
#   zkey-query-tamper (G-15) · groth16-bls12381 · circomlib-bls12381 · poseidon-bls12381 (BLS12-381 port)
#   daily-ids (loop above: hashes, separation, wallet rules) · daily-login (daily IDs with real proofs, routes and process)
node e2e-halp.mjs                 # complete login, permanent and daily + 22 rejection cases + 9 daily cases + stored-secret logins → bench-results.json
node bench-verifier.mjs           # verifier-side cost → bench-verifier-results.json
node bench-nym.mjs                # CFRG pseudonyms vs HALP → scratch/bench-nym/ (about 10 min; set BENCH_OUT_DIR)
taskset -c 2 node --import ./bench-single-thread.mjs e2e-halp.mjs   # one core, single-threaded snarkjs
```

Every bench script takes `BENCH_OUT_DIR=<dir>` to write into a scratch directory instead of the committed
locations. `RUNS=15` gives the method of §5.10 (one warm-up, then 15 runs; medians and p05–p95).

**Not runnable since A1, until the paper tables are rebuilt:** `bench-pic.js` (measured Leg C alone),
`bench-emit-csv.mjs` (wrote `eval_figures/data/*.csv`, among them Leg C's) and `gen-paper-tables.mjs` (reads both).
They still load the removed Leg C modules and stop at start; `eval_figures/halp_eval_figures.py` reads their output.

Services: `npm install && npm run dev` in each of `registry-service`, `verifier-service`,
`issuer-service`, `wallet-service` (or `scripts/start-all-services.ps1`). The verifier needs
`VERIFIER_DOMAIN`, `JWT_SECRET` and `ADMIN_API_KEY` (≥ 32 bytes; `openssl rand -base64 48`), or
`NODE_ENV=development` for random dev values; and `ISSUER_PUBLIC_KEYS` to verify any proof.
Every service needs `HALP_DATA_DIR` (state survives restarts); the verifier `VERIFIER_REGISTRY_KEY` and
the registry `REGISTRY_VERIFIERS` (generate the pair with
`node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"`); the issuer
`ISSUER_POLICY_SECRET` and `ISSUER_IDENTITY_ATTRIBUTE`. Verifiers also need `VK_SHA256_D1` (the value in
`verifier-service/circuits/verification_key_with_delta1.sha256`; `VK_SHA256` alone is refused).
For daily IDs start the verifier with `VERIFIER_ID_SCOPE=daily`; without it IDs are permanent, as before.

---

## 10. Remaining work

Stage 5 connects issuance over HTTP; Stage 6 connects the login.

```
ISSUANCE (once per credential)
  wallet:  ms (uniform mod q, keytar)  ──holderCommit──►  {C = s'·h0 + ms·h1, PoK}
  issuer:  verify PoK, vet attributes, blindSign  ──►  {A, e, s''}, pk
  wallet:  unblind → (A, e, s) over [ms, attrs], verify, store {VC, sig, pk}

LOGIN (every session, per domain)
  verifier ──► {challengeId, challenge, domain = VERIFIER_DOMAIN, [idScope, day]}
  wallet:   target = loginTarget(verifierUrl, challenge, pins)   (origin, day, kind of ID; mismatch → refuse)  [done]
  wallet:   nonce, P, Nf ; proveAuth({context = the challenge record, purpose 'login', issuerPk}, wallet)   [done, G-5, A1]
            wallet = openCommittedProver(zkey, wasm, VK_SHA256_D1): Leg A, D-link, Groth16, self-check     [done]
  wallet ──► {challengeId, package: toWire(pkg)}    (no ms, v, C or publicSignals)                       [done, G-6]
  verifier: verifyLoginRequest(body, {purpose 'login', ISSUER_PUBLIC_KEYS, key, VERIFIER_DOMAIN})         [done, G-5]
            → JWT (jwtManager.sign, sub = pseudonym) + sessionTracker.recordSession                     [Stage 6]

REVOCATION
  admin / IDS / proven self-ban [done, G-2] ──► signed write into the verifier's own ban list [done, G-1]
```

1. Issuer `/credentials/request` + `/approve`: accept `BlindCommitMsg`, return `PartialSigMsg`; wallet keeps `s'` until approval, then unblinds. `/approve` must call `issuancePolicy().recordIssued(idKey, …)` and issuer-side revocation `recordRevoked` (R-2); persist the request queue (`openLog`).
2. Wire `proveAuth` into `wallet-service /authenticate`, with a wallet opened once by `openCommittedProver`. The request must carry the **verifier URL**, not a domain: decide with `loginTarget(verifierUrl, challenge, pins)`, where `pins = new IdScopePins(openLog('id-scopes'))`, and refuse on any `DomainError` (G-12, daily IDs). `target.contextHash` goes into `proveAuth` as `domainHash`. Resetting a pin must stay a local user action, not an open HTTP route. The wallet-service makes the HTTPS call itself, so it sees the real host.
3. Implement `/proof/verify/hybrid`: call `verifyLoginRequest(body, {purpose: 'login', idScope: verifierIdScope(), …})` (it already consumes the challenge, checks the domain, the pinned issuer keys, the D-link, Groth16 and the ban list), feed the IDS on failure like `/admin/self-revoke`, then `sessionTracker.recordSession(P, Nf, domain, result.day)` + `jwtManager.sign`. Set `ISSUER_PUBLIC_KEYS`.
4. Update the wallet and verifier UIs.
5. Open: R-2 permanent fix (decide on `docs/r2-identity-bound-ms.md`, then build; it needs a new issuance link since A1), R-3 multi-party ceremony (pinning is done; a new setup means new `VK_SHA256` and `VK_SHA256_D1`, and the ceremony must output δ1; since the BLS12-381 port it includes HALP's own phase 1, `docs/defect-remediation-plan.md` §5); and the UIs: the verifier UI's self-revoke form still sends the old `{nullifier, domain}` body, which is refused.
6. Shown attributes: the package carries them only as numbers (`m_i`, a hash of the text). For a real login the verifier also needs the readable text, and must hash it itself and compare. The package has no field for it yet.
7. Secrets stored under the old 128-bit rule keep about 2^64 quantum search cost until the holder gets a new credential with a new, full-size secret (§5.9). There is no re-issuance flow yet.
8. Daily IDs are **built** (2026-12-26, [docs/daily-ids.md](docs/daily-ids.md)); the HTTP login and the wallet's settings page for the stored kind come with items 2–4. Deliberately not built: IDs per "poll #123" named by the website (a website could reuse one name every day and get a permanent ID back). Planned changes to the protocol (`TODO.md`), **not built**:
   - **Standard BBS:** issuance and Leg A on the CFRG drafts instead of HALP's own BBS+ ([docs/pq-migration-plan.md](docs/pq-migration-plan.md), phases 5 and 6). With a full-size `ms`, phase 5 may not need its raw-scalar extension (to check).
   - **Written privacy proof** (phase 7), and a written soundness proof of the D-link composition (§5.8).
   - **Paper tables:** rebuild `bench-emit-csv.mjs`, `gen-paper-tables.mjs` and the figures for A1 (§9).
