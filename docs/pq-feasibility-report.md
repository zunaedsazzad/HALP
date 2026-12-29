# Feasibility: "post-quantum-unlinkable, revocable per-verifier pseudonyms for standard BBS credentials"

Date: 2026-12-09. Read-only analysis of the working tree on top of `f869553`. That tree includes the
uncommitted R-3 pin work. No source, circuit or config file was changed. The scratch outputs are:

- `scratch/bench/` holds the benchmark JSON and `run.log`.
- `scratch/circuits/halp-auth-2limb.circom` is a constraint-count copy of the circuit.
- `scratch/nym-proxy-estimate.mjs` is a proxy cost model for the CFRG pseudonym baseline.

> **Update 2026-12-17 — Leg B is on BLS12-381.** The circuit, Poseidon and the embedded curve moved off BN254
> (`docs/leg-b-curve-migration.md`; measured numbers in `docs/implementation-record.md`). The analysis below
> is the 2026-12-09 snapshot. Rows and sections it changes carry a dated note: §2 rows 7–10, the `C_bj` row of
> §3, the constraint counts of §5, §8 route 1 and §9 risks 2 and 5. The privacy argument does not depend on
> the curve and stands.

Drafts read: `draft-irtf-cfrg-bbs-per-verifier-linkability-05`, `draft-irtf-cfrg-bbs-blind-signatures-05` and
`draft-irtf-cfrg-bbs-signatures-15`. The zk-promises paper was read in its USENIX Security 2025 version.

---

## 1. Summary

- **Overall difficulty: medium–high.** The privacy argument is mostly there already. The CFRG work is the
  expensive part: HALP signs BBS+ `(A, e, s)`, and CFRG signs BBS `(A, e)` under a different blinding model.
- **Single biggest blocker:** item 3. For "standard BBS credentials", issuance and Leg A must both move from
  BBS+ to CFRG BBS. `ms` must also enter as a raw 128-bit committed scalar. Blind BBS -05 hashes committed
  messages to scalars, so that step is an extension of the draft, not byte-compatible usage.
- **The privacy claim survives a component-by-component check.** No value sent at login relies on discrete log
  for hiding:
  - Leg A, `C_bj`, `P_bls`, link ① and the Groth16 proof hide `ms` perfectly, or up to ≈2^-128 from wide
    reduction.
  - Leg C's integer response is statistical, at 2^-88 per repetition and ≤ 8·2^-88 per login.
  - Only `P` and `Nf` depend on `ms`, through Poseidon. Linking therefore reduces to a Poseidon preimage
    search over 128-bit `ms` (Grover ≈ 2^64), for any number of domains.
- **The wording must change.** HALP's unlinkability is *computational* post-quantum, not *everlasting*. An
  unbounded classical adversary recovers `ms` from one `Nf` by brute force. The CFRG draft's "limited
  everlasting" claim is information-theoretic, for at most N−1 contexts. The two claims are different kinds,
  and the paper must say so.
- **"Revocable" holds only classically.** A cryptographically relevant quantum computer (CRQC) breaks issuer
  unforgeability (sk from pk), Groth16 soundness (trapdoor from the CRS) and Pedersen binding. It can then
  forge a non-membership proof for a banned `Nf`. Only the privacy of past sessions survives.
- **Recommendation for item 1: keep 128-bit `ms`.** Moving to 256 bits is the following work:
  - a new circuit (measured: 19,879 → 22,184 constraints, +11.6%);
  - a new zkey, a new ceremony and a new pin;
  - two Leg C instances (≈ +1.5 KiB);
  - a two-message Leg A;
  - about 25 files touched.

  It buys category-3-style margin and removes the multi-target caveat, but it is not needed for a category-1
  claim.
- **Crossover is real but late.** The proxy is HALP's own BBS+ code on noble, at N+1 hidden messages:
  - The CFRG pseudonym proof is smaller than HALP's 3,595 B envelope up to N ≈ 100.
  - It is faster to prove than HALP's 791 ms up to N ≈ 100–130.
  - It is faster to verify than HALP's 111 ms only up to N ≈ 20.

  An optimised BBS library would push the time crossovers far higher. HALP's cost is constant in the number
  of domains, and its time is dominated by snarkjs Groth16 (620 ms).
- **R-3 does not affect the privacy claim.** Groth16 is perfectly zero-knowledge for any well-formed CRS. The
  setup matters for soundness only. Two gaps remain:
  - The prover checks the vk hash but not CRS well-formedness (δ ≠ 0).
  - A universal-setup swap (PLONK) is possible with snarkjs, but `vk-pin.ts` accepts Groth16 only.

---

## 2. Verified facts

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| 1 | `Nf` is a public input of the circuit | **True** | Declared public at `circuits/halp-auth.circom:281` and in `main` at `:390`. Order `[pseudonym, nullifier, commitmentX, commitmentY, registryRoot, challenge, domainHash, sessionNonce]` (`wallet-sdk/src/auth-orchestrator.ts:201-210`) |
| 2 | The circuit forces `Nf = low252(Poseidon(ms, domainHash))` | **True** | `halp-auth.circom:321-338` (`Num2Bits_strict`, recomposition of the low 252 bits) |
| 3 | The verifier also checks `Nf` against the registry directly | **True** | In-circuit non-membership against the public root: `halp-auth.circom:352-361`. Out of circuit, `verifyLoginRequest` takes `Nf` from the **verified** public signals (`verifier-service/src/services/auth-checks.ts:189-190`) and calls `/nullifiers/check` (`:192-195`; atomic root + `used` lookup `:66-87`). `verifyLogin` also requires the SNARK's `Nf` to equal the transcript's (`auth-orchestrator.ts:649`) |
| 4 | `ms` is generated as 128 bits | **True** | `FieldOperations.MS_BITS = 128`, `MS_BOUND = 2^128` (`wallet-sdk/src/crypto-utils.ts:54-55`). Masked uniform draw (`:85-89`). Generated at `master-secret-manager.ts:298`. Stored secrets with any other `msBits` are refused (`:179-183`) |
| 5 | The circuit range-checks `ms` to 129 bits, not 128 | **True** | `Num2Bits(msBitWidth)` (`halp-auth.circom:245-246`), instantiated `HalpAuth(20, 129)` (`:390`). Pinned by `wallet-sdk/test/circuit-bounds.test.mjs:63-65` |
| 6 | Leg C bounds `ms < 2^128` | **Partly** | `PARAMS_DEFAULT = {t:128, lc:16, ls:88, R:8}` (`crossgroup-bounded.ts:148`). `ms < 2^t` is a **prover-side** throw only (`:339-345`). The verifier checks only `0 ≤ z_ms < 2^233` (`:461`). The system bound is the circuit's 2^129 |
| 7 | `assertParams` bounds | **True** | `L_BITS = 250` (`:174`); no-wrap `t+λc+λs+1 ≤ 250` (`:197`); extraction `t+2λc+λs+1 ≤ 249` (`:203`); `R·λc ≥ 128` (`:209`); `maxLambdaS = 248 − t − 2λc` (`:186`) = **88 at t=128, λc=16** (so λs is already at its ceiling). *2026-12-17:* since Phase 1a the circuit-bound condition replaces extraction (λs = 105); since the Jubjub port `L_BITS = 251`, no-wrap `t+λc+λs+1 ≤ 251`, `maxLambdaS = 250 − t − λc` = **106** |
| 8 | The group order that bounds Leg C is Baby JubJub's ℓ ≈ 2^250.6 | **True** | `L_BJ` (`babyjub-noble.ts:51-53`). `R_BLS` (`crossgroup-bounded.ts:115`) is larger and never binds. `z_ms` must stay below ℓ_bj, not r_BLS. *2026-12-17:* now Jubjub's ℓ_J ≈ 2^251.86 (`jubjub-noble.ts` `L_J`); `babyjub-noble.ts` is gone |
| 9 | Largest `ms` the Leg C argument allows | **128 bits** (hiding), **129** (circuit) | Binding: given the circuit's knowledge-sound `ms < 2^B`, integer equality needs `2^zBits + 2^(B+λc) < ℓ_bj` (`crossgroup-bounded.ts:86-89`). At zBits = 233, λc = 16 that allows B ≤ 233. **Hiding is the real limit:** the 2^-λs statistical distance needs `c_i·ms < 2^(t+λc)` (`:57-58`), so any bit of `ms` above 128 costs one bit of λs. Aliasing caps B < 250.6 (`halp-auth.circom:237-243`). **A single-limb ms > ~216 bits cannot be hidden by this Leg C at all**. *2026-12-17:* ℓ_bj → ℓ_J ≈ 2^251.86, so aliasing caps B < 251.86; the circuit bound stays 129 |
| 10 | Leg C standalone soundness is 2^-128 | **False** | It is 2^-8 per first-round attempt (rational-witness attack, `crossgroup-bounded.ts:76-85`). The system is sound only through the circuit's `Num2Bits(129)` (`:86-93`). Note: `bench-pic.js` still **prints** "soundness 2^-128" (run log) — do not copy that into the paper. *2026-12-17:* unchanged by the port (2^-8 alone; the circuit still has `Num2Bits(129)`) |
| 11 | `ms` is BBS message index 0 | **True** | Code index 0 → generator `h_1` (`bbs-noble.ts:25-27`). Layout `[ms, ...attrs]` (`blind-issuance.ts:12-14, 56-57`). Issuance commitment `C = s'·h0 + ms·h1` (`bbs-noble.ts:234-249`) |
| 12 | Prompt: a 256-bit `ms` = "two limbs, two Leg C, a linear relation in Leg A" | **Partly wrong** | 256 bits fit neither one BLS12-381 scalar (`r_BLS` < 2^255, `bbs-noble.ts:41`) nor one BN254 field element (p < 2^254, `babyjub-noble.ts:46-48`). The natural design is **two hidden BBS messages**, one per limb, each with its own link ①, and **no linear relation**. A linear relation `m = lo + 2^128·hi` in one scalar works only if `ms` is capped at ~254 bits |
| 13 | Every login value except P, Nf hides `ms` perfectly or statistically | **True, with caveats** | §3. Caveats: Leg C is statistical (2^-88/rep). Scalars come from 48-byte wide reduction, which is statistical ≈2^-128, not perfect. A legacy DL-based G1 pseudonym exists but is **not** sent at login (`crypto-utils.ts:231-254`, `master-secret-manager.ts:308`) |
| 14 | CFRG pseudonym = `hash_to_curve_g1(ctx)·Σ nym_secrets[i]·z^i` | **True** (-05 §5) | `z = hash_to_scalar(context_id)`. §8.3 adds `api_id ‖ "VECT_NYM_SECRETS"` to z's DST and §5 does not — an inconsistency inside the draft |
| 15 | CFRG gives "limited" everlasting unlinkability for N contexts | **True, with the exact bound** | -05 §10.1: computationally unlinkable under DL; with a CRQC, unlinkable while **N > M** (M = colluding contexts). So at most **N−1** contexts, not N |
| 16 | `N_PIC_BITS=0` skips the slow bits baseline | **Partly** | That variable is read by `bench-emit-csv.mjs:50`, not by `bench-pic.js`. For `bench-pic.js` the switch is `BITS_LIST=` (`bench-pic.js:65`), which is what I used |
| 17 | Groth16 prover randomness is fresh per proof | **True** | snarkjs 0.7.6 `r = Fr.random(); s = Fr.random()` (`wallet-sdk/node_modules/snarkjs/build/main.cjs:1004-1005`) |

---

## 3. Privacy of each login component

"Hiding" means the distribution of the value, given everything else public, is independent of `ms`. It is
judged against an **unbounded** adversary, so discrete log and pairings give no protection.

| Value sent at login | Hiding type | Parameter | Notes |
|---|---|---|---|
| Leg A `A' = r1·A`, `Ā`, `d` | Perfect | `r1 ←$ Fr*`, `r2 ←$ Fr` (`bbs-noble.ts:362-368`) | `A'` uniform; `Ā = x·A'` is fixed by `A'`; `d` uniform via `r2`. Independent of which signature, and of `ms` |
| Leg A `C1, C2` + responses `ê, r̂2, r̂3, ŝ, m̂_i` | Perfect HVZK (statistical ≈2^-128 from wide reduction) | nonces `randScalar()` = 48 B mod r (`bbs-noble.ts:68-70, 371-376`) | Standard Schnorr-type: simulatable from the statement |
| Leg A `sMs = ρ_ms + c·ms mod r` | Perfect | `ρ_ms` uniform | Shared with link ①. The joint system (`sMs`, `T_link`, `z_t`, `P_bls`) has one free unknown, so `ms` stays hidden |
| Leg C `P_bls = ms·G + τ·H` (BLS G1) | Perfect Pedersen (≈2^-128) | `τ` = 48 B mod r (`crossgroup-bounded.ts:245`) | Binding needs DL; hiding does not |
| Leg C `C_bj = ms·G + ρ·H` (Baby JubJub), also SNARK publics 2–3 | Perfect Pedersen (≈2^-133) | `ρ` = 48 B mod ℓ (`:246`) | Fresh every login (`:348-351`). `H_jub` is not a reproducible NUMS point (`halp-auth.circom:209-214`); that affects binding only. *2026-12-17:* fixed: `C_bj` is on Jubjub and `G_J`, `H_J` are Zcash GroupHash points of the strings "G" and "H" (`jubjub-noble.ts`), recomputed at load and pinned against the circuit's `BASE_G`/`BASE_H` |
| Leg C `T_bls,i, T_bj,i, z_ρ,i, z_τ,i, T_link, z_t` | Perfect HVZK | uniform nonces mod ℓ / r | — |
| Leg C `z_ms,i = k_ms,i + c_i·ms` over ℤ | **Statistical** | λs = 88: Δ ≤ 2^-88 per rep, ≤ 8·2^-88 ≈ 2^-85 per login, Q·2^-85 over Q logins (`crossgroup-bounded.ts:57-58`, `randBits` `:249-252`) | The only non-perfect component. Capped by the group order: at t = 128 the best available is 2^-104 (BALANCED, 2,960 B) or 2^-118 (CONSERVATIVE, 22,560 B). 2^-128 is **impossible** on Baby JubJub at t = 128 |
| Groth16 proof `(πA, πB, πC)` | Perfect ZK given a well-formed CRS | `r, s ←$ Fr` (`main.cjs:1004-1005`) | Holds whoever ran the setup, as long as δ ≠ 0. The prover checks only the vk hash (`vk-pin.ts:74-80`), not well-formedness. So R-3 is a **soundness** issue, not a privacy one |
| `pseudonym P = Poseidon(ms, nonce, dH)` | **Computational (hash)** | `ms` 128-bit: Grover ≈ 2^64 | Fresh per session; no extra leakage beyond `Nf` |
| `nullifier Nf = low252(Poseidon(ms, dH))` | **Computational (hash)** | Same; linkable within one domain by design | Unique preimage w.h.p. (252-bit output). Multi-target: T users in one domain → ≈ √(2^128/T) to find *one* `ms` |
| SNARK `challenge` = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p | No new information | — | A function of other public values (`auth-orchestrator.ts:268-269`) |
| FS challenge `c` = SHA256(transcript) mod ℓ | No new information | — | `:267` |
| `registryRoot`, `domainHash`, `sessionNonce`, `challengeId`, `purpose` | Independent of `ms` | — | — |
| Revealed attribute scalars | Not hiding | — | Linkable by value; must be excluded from the claim or kept to non-identifying attributes |
| Issuance: `C = s'·h0 + ms·h1`, PoK `(T, z0, z1)` | Perfect | `s', k0, k1` uniform (`bbs-noble.ts:236-247`) | The issuer, even unbounded, learns nothing about `ms` |

**Anything that relies on discrete log for hiding:** none on the login path. Off the path,
`G1Operations.derivePseudonym` publishes `k_ctx·H(ctx)` with `k_ctx = SHA256(label‖ms‖ctx)`
(`crypto-utils.ts:231-254`). A CRQC recovers `k_ctx`, which is again only a hash of `ms`. It is computed at
`master-secret-manager.ts:308, 377` and not sent by any service. It should be removed, or stated as out of
scope.

**What the reduction actually says:** an unbounded adversary's view of Q logins is within ≈ Q·2^-85 of a view
that depends on `ms` only through the Poseidon outputs `{Nf_d, P_{d,n}}`. Cross-domain linking then needs
Poseidon to behave as a PRF keyed by `ms`, or a Poseidon preimage. That holds for any number of domains. There
is no published quantum or post-quantum analysis of the circomlib BN254 Poseidon (t = 3, 4) as a PRF; that
remains an assumption.

---

## 4. Work items

### Item 1 — `ms` size (details in §5)

- **Keep 128.**
  - Change: no code. Restate the claim as NIST category 1, per target, with the multi-target caveat.
  - Tests: none break.
  - New circuit, zkey or setup: no.
  - **Effort S**: writing only.
  - Risk: a reviewer may reject category 1 for a long-lived identifier, because `ms` is never rotated and
    linking is retroactive.
- **Two-limb 256.**
  - Files: everything listed in §5.
  - Tests: about 20 test files and 4 harnesses assume one 128/129-bit `ms` (grep count in §5).
  - New circuit, new zkey, new ceremony and a new `VK_SHA256`: yes.
  - **Effort L**: 4–6 weeks, because it touches the circuit, three proof legs, the wire format, issuance and
    storage.
  - Risk: a new NUMS generator `G'_jub` is needed. Leg C can stay per-limb with today's parameters.

### Item 2 — prove every login component hides `ms` against a quantum adversary

- **Change:** mostly paper text. §3 is the skeleton: a hybrid argument with one perfect simulator per leg plus
  the Leg C statistical term.
- **Optional code:**
  1. A **simulator test**: build Legs A and C transcripts without `ms`, by choosing responses first and
     solving for the commitments, and check that `verifyAuth` accepts them. That demonstrates HVZK concretely.
  2. Have the prover reject a zkey with δ₁ or δ₂ = identity, or run `snarkjs zkey verify` once against the
     ptau.
  3. Remove the legacy G1 pseudonym (`crypto-utils.ts:231-254`, `master-secret-manager.ts:308-309, 348-380`).
- **Tests that break:** none for items 1–2. Item 3 breaks `test/nym-key.test.ts`.
- **New tests:** `hvzk-simulator.test.ts`, plus a CRS well-formedness check.
- **New circuit or setup:** no.
- **Effort S–M** (1–2 weeks). The reduction is standard; writing it carefully for three legs and one shared
  challenge is the work.
- **Risks:**
  - The Poseidon PRF assumption has no quantum analysis.
  - λs = 88 can be argued, but it is below 128. Raising it costs size: 2^-104 at 2,960 B; 2^-118 at 22.5 KB.
  - Q·2^-85 accumulates over the number of logins.

### Item 3 — CFRG Blind BBS (BLS12-381-SHA-256) issuance with `ms` as a committed message

**Differences to close:** see §6.

**Files and functions to change:**

- `bbs-noble.ts`, in whole or as a new `bbs-cfrg.ts`:
  - signing over `(A, e)`, with `e = hash_to_scalar(SK‖B)`;
  - `create_generators` (seeded `expand_message_xmd` chain, `api_id`);
  - `hash_to_scalar` (48-byte xmd);
  - `calculate_domain`;
  - `messages_to_scalars`;
  - Blind `Commit` / `CommitVerify` (challenge-form PoK);
  - `BlindSign`, `BlindVerify`;
  - octet encodings.

  noble already exports `expand_message_xmd` (`@noble/curves/abstract/hash-to-curve.d.ts:60`).
- **Leg A** (`proveHiddenCommit/Finish`, `verifyHidden`) must be re-based onto `(A, e)` with the CFRG
  `(Abar, Bbar, D)` proof. A BBS+ proof cannot verify a BBS signature.
- `blind-issuance.ts`: holder commit, issuer sign, unblind (no `s'+s''`), message layout.
- `auth-orchestrator.ts`: the transcript, `toWire` / `parseAuthPackage`, sizes.
- `crossgroup-bounded.ts:384, 436`: link ① reduces `c` mod ℓ (`cc = cL(c)`). If Leg A's challenge becomes
  the CFRG one (mod r), link ① must use it mod r. It is a BLS-only equation, so this is safe.
- Issuer and verifier services (Stage 5).

**Can the CFRG format coexist with HALP's single Fiat–Shamir challenge?**

- **Issuance: yes.** It is a separate protocol and does not touch the login challenge.
- **Login: yes, and Leg A can even be a standard CFRG proof.** CFRG `CoreProofGen` is decomposed into
  `ProofInit → ProofChallengeCalculate → ProofFinalize` (BBS -15 §3.7; Blind -05 §4.3.4).
  1. Run `ProofInit`.
  2. Take the nonce `m~` for the `ms` index and use it as Leg C's `ρ_ms`.
  3. Compute Leg C's first round.
  4. Put the HALP transcript (context, Leg C bytes, P, Nf, nonce, domainHash) into the **presentation header
     `ph`**, which enters the challenge (BBS -15 §3.7.5).
  5. Finalize.

  The verifier runs the standard `ProofVerify(ph)` and reads `m̂_ms` from the proof as `sMs`. Leg C, the SNARK
  binding and the domain checks stay custom.

  Caveat: standard libraries do not expose `m~_ms`, so HALP must ship its own core implementation. Validate it
  against the draft's test vectors.

**Blocking gap:** `ms` must be a **raw 128-bit scalar**.

- Blind -05 `Commit` maps committed messages through `messages_to_scalars`, which hashes them (§4.1.1). A
  hashed `ms` is a full-field scalar, and Leg C fails.
- The per-verifier draft appends raw `prover_nyms` scalars (-05 §7.1.1), so there is a precedent. But using it
  is an extension, not byte-compatible Blind BBS.
- The nym draft's `nym_secrets[-1] = prover_nyms[-1] + signer_nym_entropy` (§7.1.3) makes the last nym
  secret full-field. **HALP's `ms` therefore cannot be a CFRG nym secret.** It must be an ordinary committed
  scalar with no signer entropy.

**Tests:**

- These break:
  - `test/bbs-noble.test.ts` (15 checks);
  - `blind-issuance.test.ts` (7);
  - `auth-orchestrator.test.ts` (21);
  - `nonce-reuse-extraction`, `single-use-state`, `wire-format`, `login-context`, `domain-binding`;
  - every `.mjs` harness that builds a credential;
  - the e2e size assertions.
- New tests:
  - CFRG test vectors: BBS -15 §8 (generators, `hash_to_scalar`, sign, proof with mocked scalars) and
    Blind -05 §10.1;
  - a `ph`-bound Leg A test;
  - a link ① test under a mod-r challenge.

**New circuit, zkey or setup:** no. The circuit sees only `C_bj`.

**Effort: L** (3–5 weeks). It is a new BBS core, a Leg A rewrite, issuance, and spec conformance.

**Risks:** the drafts are still moving. The ones read here are dated October–November 2026, and their own
cross-references are stale (they cite BBS -03 and -07). `signer_blind` is defined but unused in Blind -05.
Test vectors are marked "work in progress".

### Item 4 — CFRG BBS-pseudonym baseline (N-element nym vector) in the SDK

- **What to build:** a new `bbs-pseudonym.ts` on top of the item-3 core:
  - `CommitWithNym`, `BlindSignWithNym` (header gets `I2OSP(N,8)`, `B += J_last·signer_nym_entropy`),
    `VerifyFinalizeWithNym`;
  - `ProofGenWithNym` / `ProofVerifyWithNym` with `OP = hash_to_curve_g1(ctx, api_id)`,
    `z = hash_to_scalar(ctx, api_id‖"VECT_NYM_SECRETS")`, `pseudonym = OP·Σ nym_i z^i`;
  - the `COM_DIS_` generators.
- **Tests:** nothing existing breaks. Add test vectors from -05 §13 (N = 1 and N = 10), determinism per
  context, and unlinkability of pseudonyms across contexts.
- **New circuit or setup:** none.
- **Effort: M** (1–2 weeks) after item 3; L on its own. The BBS core is the shared cost, so build it once.
- **Risks:**
  - The api_id inconsistency between §5 and §8.3 (follow §8 and the vectors).
  - N is fixed at issuance (§7.1.1).
  - With a CRQC the unlinkability bound is N−1 contexts.

### Item 5 — benchmark HALP vs BBS pseudonyms for N = 1, 10, 100, 1000

- **Change:** a new `bench-nym.mjs` with `BENCH_OUT_DIR` support, CSV output, and new figure and table
  generators.
- **Tests:** none.
- **Effort: S** once item 4 exists.
- **Risks:**
  - **Library fairness:** HALP's Groth16 runs in snarkjs (wasm, threaded); BBS runs in noble (single-threaded
    JS). Report both with the same arithmetic, or move both to Rust (blst/arkworks), as `bench-pic.js` already
    does for the bits baseline.
  - Report N = 1000 issuance cost as well. The commitment PoK grows with N.
- **Proxy numbers now:** see §7.

### Item 6 — finish Stage 6 (HTTP login) for end-to-end latency

The steps are listed in overview §10 items 1–4:

- `/credentials/approve` does blind signing and persists the queue.
- A Groth16 SDK module moves out of `e2e-halp.mjs` and calls `assertZkeyPinned`.
- wallet-service `/authenticate` uses `loginDomain(verifierUrl, challenge)`.
- `/proof/verify/hybrid` calls the existing `verifyLoginRequest` (`auth-checks.ts:143-197`), then the session
  tracker and JWT.
- The registry's real tree feeds the wallet's witness. The UIs are updated.

**Tests:** the 501 assertions in the route tests flip. New tests: live login over HTTP, IDS feeding, and JWT
issuance.

**New circuit or setup:** no.

**Effort: M** (2–3 weeks). It needs keytar, all four services, and a real registry witness. If item 3 lands
first, Stage 5 must be redone, so **do item 3 before Stage 5**.

**Risk:** network latency will dominate. Measure on loopback and on a WAN profile.

### Item 7 — replace the single-party Groth16 phase 2 (R-3), or justify a universal setup

- **Option A: run the multi-party ceremony.** Procedure in `docs/defect-remediation-plan.md:152-171`.
  - Code changes: none. Tooling: an optional script. Effort S (days), plus coordinating at least 3
    contributors. Each new circuit (item 1, 256-bit path) needs a new ceremony.
  - Add a prover-side well-formedness check: δ ≠ 0, or `zkey verify` against the Hermez ptau
    (`circuits/build/powersOfTau28_hez_final_16.ptau`).
- **Option B: PLONK or FFLONK** on the same universal Hermez ptau, which has no circuit-specific setup.
  - Code changes:
    - `circuits/scripts/trusted-setup.js`;
    - `export-keys.js`;
    - `vk-pin.ts:42`, which accepts `protocol === 'groth16'` only;
    - `snark-verifier.ts` and `auth-checks.ts:182` (`groth16.verify` → `plonk.verify`);
    - e2e and the benches.
  - Tests that break: `vk-pin.test.mjs`, `self-revoke.test.mjs`, the e2e and the benches.
  - Effort S–M.
  - Cost: the proof grows from ~0.8 KB to roughly 1–2 KB, and snarkjs PLONK proving is typically several
    times slower than Groth16 (**not measured here**).
- **For the paper:** the PQ privacy claim does **not** depend on the setup (§3, Groth16 row). Say so. The
  ceremony is needed for classical soundness only.

---

## 5. `ms` size decision

| | **Keep 128-bit** (recommended) | **Two-limb 256-bit** |
|---|---|---|
| Quantum linking cost | Grover ≈ 2^64 Poseidon evaluations per target (category 1, like AES-128). Multi-target ≈ √(2^128/T) | ≈ 2^128 (category 5 style); multi-target irrelevant |
| Circuit | unchanged: 19,879 constraints (13,159 non-linear + 6,720 linear); *2026-12-17:* 19,837 (13,125 + 6,712) on BLS12-381 | **22,184** (15,208 + 6,976), **+11.6%**, measured by compiling `scratch/circuits/halp-auth-2limb.circom` with circom 2.2.3. Changes: a second `Num2Bits(128)` + `EscalarMulFix(128, G'_jub)` + one `BabyAdd`; Poseidon(2) → Poseidon(3) for `Nf`; Poseidon(3) → Poseidon(4) for `P`. Fits the 2^16 ptau |
| Groth16 prove | 620 ms (measured) | ≈ 690 ms (linear scaling; estimate) |
| zkey / ceremony / pin | none | new zkey, new ceremony, new `VK_SHA256` |
| Leg C | 1,552 B; prove 15.9 ms; verify 19.4 ms | two instances: ≈ 3,104 B (≈ 2,950 B if the 160 B header's link part is shared); ≈ 32 ms / ≈ 39 ms. Same parameters per limb, same 2^-88/rep |
| Leg A | one hidden `ms` | one more hidden message (+32 B, ≈ +5 ms) and a second link ① |
| Envelope | 3,595 B | ≈ 5.2 KB |
| BBS layout | `ms` at index 0 | `ms_lo`, `ms_hi` as two committed messages. One scalar cannot hold 256 bits (`r_BLS` < 2^255) |
| A new NUMS generator | no | yes: `G'_jub` for the high limb, in both `babyjub-noble.ts` and the circuit |
| Statistical hiding | 2^-88/rep | unchanged per limb; doubled per login (≈ 2^-84) |
| Effort | S | L (4–6 weeks) |

**Every place the 128/129-bit single-`ms` bound is assumed** (by grep; the count of matching lines is in
brackets):

- `circuits/halp-auth.circom` [5]: `:237-246`, `:384-390`.
- `crypto-utils.ts` [11]: `MS_BITS`, `MS_BOUND`, `randomMasterSecret`, `assertMasterSecret`, `deriveNymKey`.
- `master-secret-manager.ts` [9]: the `msBits` metadata check `:179`, generation `:298`, export/import.
- `crossgroup-bounded.ts` [4]: `PARAMS_*`, `t`, the prover range check `:339`.
- `crossgroup-eq-bits.ts` [1].
- `auth-orchestrator.ts` [1].
- `verifier-service/src/services/auth-checks.ts` [1].
- `index.ts` [1].
- Bench scripts: `e2e-halp.mjs` [8], `bench-emit-csv.mjs` [7], `bench-verifier.mjs` [2],
  `gen-paper-tables.mjs` [1].
- Tests:
  - `circuit-bounds.test.mjs` [10], `nym-key.test.ts` [8];
  - `self-revoke`, `phase1-defects` [3 each];
  - `login-context` [2];
  - one each: `challenge-binding`, `domainhash-forgery`, `domain-origin`, `domain-binding`,
    `master-secret`, `nonce-reuse-extraction`, `single-use-state`, `vk-pin`, `wire-format`.
- Indirectly:
  - `poseidon-hash.ts`: P and Nf are hashed with a single `ms` input;
  - `bbs-noble.ts:391-425`: only index 0 is exposed as `ρ_ms` / `sMs`;
  - `blind-issuance.ts:56-57`: `[ms, ...attrs]`.

---

## 6. CFRG compatibility gaps (HALP issuance and Leg A vs CFRG)

1. **Signature scheme.** HALP signs BBS+ `(A, e, s)` (`bbs-noble.ts:18-22`). CFRG signs BBS `(A, e)`, 80 B
   (BBS -15 §3.6.1; Blind -05 §4.3.3).
2. **`e`.** HALP draws it at random (`bbs-noble.ts:205, 278`). CFRG computes
   `e = hash_to_scalar(serialize(SK, B), api_id‖"H2S_")`, so signing is deterministic.
3. **Blinding model.** HALP splits `s = s' + s''` (`bbs-noble.ts:279, 300`). CFRG has no `s`: the prover's
   `secret_prover_blind` is a **signed message** on generator `Q_2`. `signer_blind` is defined but unused
   in -05.
4. **Generators.**
   - HALP: `hash_to_curve("HALP_BBS_H_i", DST "HALP_BBS_GENERATORS_V1")`, a single family `h0..hL`
     (`bbs-noble.ts:51, 98-108`).
   - CFRG: a seeded `expand_message` chain with `api_id ‖ "SIG_GENERATOR_SEED_"` / `"SIG_GENERATOR_DST_"`
     (BBS -15 §4.1.1); `Q_1` and `H_1..H_L` for signer messages; a separate `"BLIND_" ‖ api_id` family
     `Q_2, J_1..J_M` for committed messages.
5. **Domain scalar and header.** HALP has none: `B = g1 + s·h0 + Σ m_i h_i` (`bbs-noble.ts:194-201`). CFRG
   computes `B = P1 + Q_1·domain + Σ H_i·msg_i + commitment`, where `domain` hashes PK, the generators, the
   header and `api_id` (Blind -05 §5.2; BBS -15 §4.2.3).
6. **Message → scalar.** HALP: `sha256("HALP_BBS_MSG_V1"‖msg) mod r`, a 32-byte reduction with visible bias
   (`bbs-noble.ts:114-118`). CFRG: `hash_to_scalar` = 48-byte `expand_message_xmd`, DST
   `api_id‖"MAP_MSG_TO_SCALAR_AS_HASH_"`.
7. **Message order.** HALP: `ms` first, then attributes (`blind-issuance.ts:12-14`). CFRG: signer messages,
   then `secret_prover_blind`, then committed messages (Blind -05 §4.2.3, offset `+L+1`).
8. **Committed `ms` as a raw scalar.** HALP commits the integer `ms` directly. CFRG `Commit` hashes committed
   messages (§4.1.1). This is an extension; there is a precedent in the nym draft's raw `prover_nyms`.
9. **Commitment proof.** HALP: `(C, T, z0, z1)`, challenge `sha256("HALP_BBS_BLINDCOMMIT_V1"‖C‖T) mod r`
   (`bbs-noble.ts:225-249`). CFRG: `(C, s^, m^_1..m^_M, challenge)` in challenge form, with a DST of
   `api_id‖"H2S_"` and the generators hashed in (§4.3.1). Its size is `112 + 32·M` B.
10. **Key generation.** HALP: `sk ←$ Fr*` (`bbs-noble.ts:189-192`). CFRG `KeyGen` derives `sk` from key
    material with `KEYGEN_DST`. Interoperable at the key level; only a reproducible derivation is missing.
11. **Presentation proof.**
    - HALP is CDL16-style: `(A', Ā, d, C1, C2, ê, r̂2, r̂3, ŝ, m̂)`, 656 B for one hidden attribute.
    - CFRG: `(Abar, Bbar, D, e^, r1^, r3^, m^_j, c)`, `272 + 32·U` B (BBS -15 §3.7, §4.2.5.4).
12. **Challenge.** HALP: an external SHA-256 of the transcript, **mod ℓ_bj** (`auth-orchestrator.ts:267`).
    CFRG: `hash_to_scalar` mod r, over `(R, disclosed, Abar, Bbar, D, T1, T2, domain) ‖ ph`.
13. **Encodings.** Both use compressed BLS12-381 points (48 B G1, 96 B G2). Byte-level conformance of
    scalars and lengths (I2OSP) is **unverified** against the test vectors.
14. **Ciphersuite and api_id.** HALP has none. CFRG uses `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_`,
    and for pseudonyms `…_H2G_HM2S_PSEUDONYM_` (per-verifier -05 §13.1.1).

---

## 7. Baseline benchmark numbers

**Machine:**

- Hardware: 12th Gen Intel Core i5-1235U (12 logical CPUs), 15.3 GiB RAM.
- Software: Linux 7.0.0-44, node v22.22.1, snarkjs 0.7.6, circom 2.2.3.
- Settings: Leg C PARAMS_DEFAULT; 20-level tree; 1 revealed attribute.
- The run went sequentially on 2026-12-09 at 03:24 (load 1.2). The three scripts all exited 0
  (`scratch/bench/run.log`).

| Component | Prove (ms) | Verify (ms) | Size (B) | Source |
|---|---|---|---|---|
| Leg A (BBS+ hidden-`ms` proof) | ≈ 98 (derived: proveAuth − Leg C) | ≈ 80 (derived: verifyLogin − Leg C) | 656 | `bench-results.json` |
| Leg C (bounded, default) | 15.9 ± 0.8 | 19.4 ± 0.4 | 1,552 | `bench-pic.json`, n = 5 |
| Legs A + C (proveAuth / verifyLogin) | 114.2 ± 11.4 | 99.4 ± 7.3 | 2,208 | e2e, n = 5 |
| Leg B witness generation | 56.6 ± 3.6 | — | — | e2e |
| Leg B Groth16 | 620.1 ± 25.0 | 11.2 ± 1.4 | 1,387 (JSON proof + 8 signals; ≈ 128 B compressed proof + 256 B signals) | e2e |
| **Total login** | **791.0** | **110.7** | **3,595** | e2e |
| Verifier bench, separate run | — | 94.7 total (Groth16 10.0 ± 1.4; A+C 84.7 ± 2.0) | — | `bench-verifier-results.json`, n = 50 / 20 |
| Issuance (blind issue + unblind) | 128.3 ± 13.5 | — | — | e2e |
| Leg C balanced (λs = 104) | 28.0 | 30.5 | 2,960 | `bench-pic.json` |
| Leg C conservative (λs = 118) | 213.7 | 156.4 | 22,560 | `bench-pic.json` |

All 16 e2e rejection cases passed. The `Num2Bits_147` error line in the log is the expected
`circuitRejectsAliasedMs` case.

**Proxy for the CFRG pseudonym baseline (`scratch/nym-proxy-estimate.mjs`, n = 3; not the CFRG
algorithm).** The model is HALP's BBS+ prover with N + 1 hidden messages, plus one G1 multiplication for
`OP·poly` and a 2-term check. The size uses the CFRG formula `8 + 272 + 32·(N+1) + 48`.

| N | Prove (ms) | Verify (ms) | Size (B) | vs HALP (791 / 111 ms / 3,595 B) |
|---|---|---|---|---|
| 1 | 47 | 48 | 392 | CFRG cheaper on every axis |
| 10 | 98 | 72 | 680 | CFRG cheaper |
| 100 | 628 | 328 | 3,560 | size ≈ equal; prove ≈ equal; HALP verifies 3× faster |
| 1000 | 5,732 | 2,885 | 32,360 | HALP 7× faster to prove, 26× faster to verify, 9× smaller |

The proxy uses unprepared noble G1 multiplications (about 3 ms each, per the comment at
`crossgroup-bounded.ts:232-234`). An MSM-based BBS library would be 10–50× faster per message, which moves the
time crossovers up. The **size** crossover (N ≈ 100) does not depend on the library.

---

## 8. Optional: enrollment nullifier + zk-promises

**What was verified** from the USENIX Security 2025 PDF, via local text extraction:

- zk-promises uses **Groth16** with **Poseidon for all hashes** and **Schnorr over Jubjub**. It is written in
  Rust on the **Arkworks** crates (§5.4). The code is at `github.com/moshih/zk-promises` (footnote 8).
- User state is a "zk-object". Only hiding **commitments** go on a bulletin board, with Merkle-tree
  membership proven inside the SNARK. Each update reveals the object's **serial number** (nullifier) and
  appends a new commitment (§3).
- **Table 1** (i9-11900KB, 8 cores):
  - client "Show Authorized": 316–558 ms (tree-based, callback capacity 2^16 → unlimited), 337 ms
    (signature-based);
  - client with an incremental scan: 535–972 ms;
  - server verification: 2.81 ms for every operation.
- A text search found no discussion of quantum adversaries or everlasting privacy.

**What was inferred, not verified:**

- **Curve:** Jubjub is defined over the BLS12-381 scalar field, so the SNARK is very likely Groth16 on
  **BLS12-381** and Poseidon runs over its Fr. The extracted text does not name the pairing curve.
- **Groth16 proof size:** not stated in the extracted text.

**What HALP would need to expose:** a commitment to `ms` that the zk-promises circuit can open. There are two
routes.

1. **Same field (simplest).** Port the zk-promises circuits to BN254, which Arkworks supports. Then the
   enrollment object commits to `ms`, and the enrollment proof opens HALP's per-session `C_bj` on Baby JubJub.
   No new link proof is needed, and `C_bj` is already fresh per session.
   *2026-12-17:* HALP's Leg B is now on BLS12-381 with `C_bj` on Jubjub, so this route needs no port at all:
   zk-promises (Groth16, Poseidon, Jubjub) and HALP share the field. The Poseidon parameters must still match
   (HALP uses the reference generator's x5_255 family; `docs/leg-b-curve-migration.md` §2).
2. **Keep BLS12-381.** Add a Jubjub Pedersen commitment `ms·G_J + r·H_J`, opened in the zk-promises
   circuit, and link it with a **Leg C-style bounded proof** to HALP's `P_bls` (BLS12-381 G1) or to
   `C_bj`. Jubjub's prime subgroup has order ≈ 2^251.9, which is similar to ℓ_bj ≈ 2^250.6. At t = 128 the
   same parameters fit: about 1.5 KB and about 20 ms each way. This is unverified until built. The SNARK must
   also range-check `ms < 2^129`, as HALP's does, or Leg C is not sound (§2 row 10).

**Design caveats:**

- `Nf` is shown **once**, at enrollment. It stops the same `ms` from enrolling twice in one domain. Later bans
  run through zk-promises callbacks, not the registry, so HALP's registry is only an enrollment gate there.
- R-2 still applies: a new credential means a new `ms`, which can enroll again.
- **PQ status of zk-promises sessions is unverified.** It depends on whether its object commitments are
  hiding against unbounded adversaries. Poseidon commitments with a random opening are hiding only
  computationally, through the hash. Serial numbers are random, and Groth16 has perfect ZK.
  Update 2026-12-29: the code was read; session privacy is plausibly computational, like HALP's (argued, not proved;
  `docs/zk-promises-comparison.md` §2).

---

## 9. Risks and open questions (what could make the paper claim false)

1. **"Everlasting" is the wrong word.** One `Nf` information-theoretically determines `ms`, because a 128-bit
   `ms` maps to a 252-bit output. Claim **post-quantum computational unlinkability** that rests on Poseidon.
   Contrast it explicitly with CFRG's information-theoretic bound of at most N−1 contexts.
2. **Poseidon under quantum attack.** There is no published analysis of circomlib BN254 Poseidon as a
   quantum-secure PRF or preimage-resistant function (*2026-12-17:* now Poseidon over the BLS12-381 scalar
   field; the same holds for it). Algebraic (CICO-style) attacks with a 128-bit unknown
   are also unexplored. Grover is the assumed best attack.
3. **Multi-target search.** Finding *some* user's `ms` among T users of one domain costs ≈ √(2^128/T). With
   T = 2^30 that is ≈ 2^49. Per-target category 1 still holds, but it must be stated. The 256-bit path
   removes the issue.
4. **Revocation and authentication are not post-quantum.** A CRQC:
   - recovers the BBS signing key;
   - recovers the Groth16 trapdoor, and so forges non-membership for banned users;
   - opens Pedersen commitments to any value.

   The title's "revocable" needs a classical-only qualifier.
5. **Leg C's statistical hiding is 2^-88 per repetition** (≈ 2^-85 per login, Q·2^-85 overall). It cannot
   reach 2^-128 at t = 128 on Baby JubJub. The best is 2^-118, at 22.5 KB. *2026-12-17:* 2^-106 per
   repetition since Phase 1a and the Jubjub port (2^-121 at the conservative point, 22.2 KB); still not 2^-128.
6. **Leg C alone is only 2^-8 sound.** Soundness needs `Num2Bits(129)` in the circuit. The bench script
   prints "soundness 2^-128", which must not reach the paper.
7. **Groth16 ZK needs a well-formed CRS (δ ≠ 0).** The prover checks only the vk hash. A malicious zkey with
   δ = identity could leak the witness. That is a cheap fix (§4 item 7).
8. **Randomness is wide-reduced, not exact:** 48-byte mod q, so "perfect" really means statistical
   ≈ 2^-128. Say so.
9. **Revealed attributes and metadata.** Any revealed attribute is linkable by value. IP and timing are out of
   scope.
10. **The comparison is unfair in both directions.**
    - CFRG wins on cost for small N. With an optimised library it may win up to N in the hundreds.
    - HALP wins for unlimited domains and for large N.
    - N must be fixed at issuance in CFRG (-05 §7.1.1).

    Report both security notions side by side; do not report one number.
11. **The CFRG drafts are unstable.** The drafts read are BBS -15, Blind -05 and nym -05. They have internal
    inconsistencies (nym §5 vs §8.3 api_id; Blind `signer_blind` unused) and stale cross-references. Pin the
    exact versions in the paper.
12. **Compatibility is "with an extension".** A raw-scalar committed `ms` is not plain Blind BBS. A reviewer
    may dispute "standard BBS credentials".
13. **R-2 is unchanged.** A re-issued credential gets a fresh `ms`, so bans are rate-limited, not permanent
    (`docs/r2-identity-bound-ms.md`).
14. **The code is a prototype.** HTTP login is not wired (501). Everything runs as single-threaded JS except
    snarkjs. Latency numbers are in-process.
15. **The legacy DL-based G1 pseudonym** (`crypto-utils.ts:231-254`) must stay off every wire, or be removed,
    for the "no DL-hidden value" statement to hold.

---

## 10. Suggested order of work (fastest path to the key crossover experiment first)

1. **Fix the claim text (1–2 days).** Use "post-quantum computational unlinkability, classical soundness".
   Keep 128-bit `ms` (§5) and state it as category 1 per target.
2. **Build the CFRG BBS core** (BBS -15: generators, `hash_to_scalar`, sign/verify, ProofGen/Verify with
   `ph`) and pass the draft's test vectors. This is shared by items 3 and 4. 1.5–2 weeks.
3. **Add the per-verifier pseudonym layer (item 4)** with the -05 §13 vectors. 1 week.
4. **Run the crossover experiment (item 5).** Use N = 1, 10, 100, 1000 against HALP's current 791 / 111 ms /
   3,595 B, with both on one arithmetic library. This is the paper's key figure. 2–3 days.
5. **Write the hiding proof (item 2).** Add the HVZK simulator test and the CRS well-formedness check, and
   remove the legacy G1 pseudonym. 1–2 weeks, in parallel with steps 2–4.
6. **Move issuance and Leg A to CFRG Blind BBS (item 3).** Leg A becomes a standard CFRG proof with the HALP
   transcript in `ph`, and link ① uses the mod-r challenge. 2–3 weeks on top of step 2.
7. **Run the R-3 ceremony (item 7, option A)** on the final circuit. Do it after any circuit change, so it
   runs once.
8. **Stage 6 HTTP login (item 6)** for end-to-end latency. Do Stage 5 issuance on the CFRG format from
   step 6, not the current BBS+ one.
9. **Only if reviewers require it:** the two-limb 256-bit `ms` (item 1, L). Then redo step 7.
10. **Optional:** the zk-promises enrollment prototype (§8), BN254 route first.
