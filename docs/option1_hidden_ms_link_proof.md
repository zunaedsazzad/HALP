> **Historical design document** (2026-06). File links point at code as it was before the legacy
> implementation was removed; that code is preserved at git tag `stack-l-final`. The current system
> is described in [../HALP_SYSTEM_OVERVIEW.md](../HALP_SYSTEM_OVERVIEW.md).

# Option 1 — Hidden Master Secret + Cross-Group Link Proof

**Goal:** Keep the mix-and-match fix **and** restore cross-domain unlinkability, by never revealing any commitment-derived value at presentation time.

This document covers the theory first (why the current design leaks, what the fix is, why it works), then a concrete implementation plan mapped to the real files in this repo.

---

## 1. Why the current design leaks (recap grounded in the code)

Today, the binding between the two proofs is anchored on the **commitment** `C = (Cx, Cy)`:

- In [halp-auth.circom](file:///home/zunaed/Desktop/research/Halp_system/circuits/halp-auth.circom), `commitmentX` and `commitmentY` are **public inputs** (lines 249–250, 330), and the circuit constrains `C = ms·G_jub + r·H_jub` (`BabyJubJubPedersenCommitment`, lines 193–240).
- In [hybrid-proof-generator.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/hybrid-proof-generator.ts), the commitment is carried in `SnarkPublicInputs.commitmentX/Y` (lines 112–126) and, when a BBS+ proof is present, **index 0 (the commitment) is force-revealed** (lines 538–543).
- In [hybrid-verifier.ts](file:///home/zunaed/Desktop/research/Halp_system/verifier-service/src/services/hybrid-verifier.ts), `verifyBinding()` compares the SNARK `(Cx, Cy)` against the BBS+ revealed `message[0]` (lines 540–553).

The problem: **`C` is a function of `(ms, r)` only — it has no domain input.** So `C` is *the same byte string at every verifier, in every domain, for the credential's whole lifetime.* Any two verifiers (or one network observer) can JOIN on `(Cx, Cy)` and link all of a user's sessions. Hashing it (`Poseidon(Cx, Cy)`) changes nothing: a deterministic function of a constant is still a constant.

### Why the domain-scoped `bindingTag` patch isn't enough

The sibling doc [cross_domain_unlinkability_fix.md](file:///home/zunaed/Desktop/research/Halp_system/cross_domain_unlinkability_fix.md) proposes `bindingTag = Poseidon₃(Cx, Cy, domainHash)` as a public output, with `(Cx, Cy)` moved private. That **does** fix cross-domain linkability of the tag — but it walks straight into the binding problem it documents at lines 56–100: once the commitment is hidden in *both* proofs, nothing forces the `C` opened by the SNARK to equal the `C` signed inside the BBS+ credential. The doc ends up falling back to an **architectural argument** ("stealing σ implies stealing ms, so mix-and-match adds no surface", lines 71–100). That argument is plausible operationally, but it is *not* a cryptographic binding — it's a deployment assumption about where keys live.

Option 1 closes the same gap **cryptographically**, with no appeal to key co-location.

---

## 2. The core idea (in one paragraph)

Stop putting the *commitment* in the credential. Put the **master secret `ms` itself** in as a hidden BBS+ message. Demote the Pedersen commitment `C` to an **issuance-only** artifact (it lets the issuer blind-sign a secret it can't see). At authentication, prove in zero knowledge that *the `ms` hidden inside the BBS+ proof is the same `ms` used inside the SNARK* — a **cross-group equality proof**. Because nothing constant is ever revealed, there is no cross-domain correlator; because the two proofs are handcuffed to the same secret, mix-and-match is impossible.

```
BEFORE: BBS+ proof ──┐                         ┌── SNARK proof
                     ├─ both point at public C ─┤      C is constant ⇒ linkable
                     └─────────(leak)───────────┘

AFTER:  BBS+ proof ──[hides ms]══ link proof ══[hides ms]── SNARK proof
                          every value per-session-random ⇒ unlinkable
                          same ms forced on both sides     ⇒ bound
```

---

## 3. Theory

### 3.1 What is and isn't linkable in BBS+

A BBS+ presentation has a property the system already relies on for attributes: **hidden messages are unlinkable.** Each presentation is freshly randomized; two proofs over the same signature are unrelated random-looking blobs. Linkability only enters when a message is **revealed**, because a revealed message is a literal repeated byte string. The current design reveals `message[0]` (the commitment) — that is the entire leak. Option 1 removes every revealed-and-constant value.

### 3.2 Issuance: blind-sign `ms` (the issuer never sees the secret)

At a glance:

1. Wallet picks `ms` and a blinding scalar `s'`; forms a **BBS+ blinding commitment** `C = h₀^{s'} · h₁^{ms}` in BLS12-381 G1 (over the issuer's BBS+ generators — *not* Baby JubJub), and a Schnorr PoK that it knows `(s', ms)`.
2. Wallet sends `(C, PoK)` to the issuer.
3. Issuer checks the PoK, then **blind-signs**: it folds in `g₁`, its own attribute messages, and its own blinding `s''`, and produces a partial signature `(A, e, s'')` — without ever learning `ms`.
4. Wallet **unblinds**: sets `s = s' + s''` and now holds an ordinary BBS+ signature `σ = (A, e, s)` over the full vector `(ms, attr₂, …, attr_L)`.

Key change vs. today: **`message[0]` becomes the scalar `ms`, not a hex string of `C`.** A scalar keeps algebraic structure, which the link proof needs. A hashed hex string is opaque — which is exactly why the current design was forced to *reveal* it to bind. After issuance, the blinding commitment `C` is thrown away; no verifier ever sees it.

> [!IMPORTANT]
> **This retires Baby JubJub entirely.** The old `C = ms·G_jub + r·H_jub` existed only so the *SNARK* could verify the commitment inside BN254. In Option 1 the SNARK no longer checks any Pedersen commitment, so the Baby JubJub commitment has no remaining job. The issuance gate is now the BBS+ G1 blinding commitment above, and the link proof (Leg C) uses BLS12-381 G1 bit-commitments. Baby JubJub, `EscalarMulFix`, and `H_jub` all disappear from the system.

The full mechanics of step 3–4 are below.

### 3.2.1 Blind BBS+ issuance, step by step (the math)

**Setup / notation.** BBS+ public parameters are `g₁ ∈ G1`, message generators `h₀, h₁, …, h_L ∈ G1`, and the issuer keypair `(x, w = g₂^x)` with `w` the published public key. The message vector is `(m₁, …, m_L)` where we place `m₁ = ms` (the hidden secret) and `m₂ … m_L` are issuer-known attributes. Recall an ordinary BBS+ signature is `(A, e, s)` with

```
B = g₁ · h₀^{s} · h₁^{m₁} · … · h_L^{m_L}        A = B^{1/(x + e)}
verify:  e(A, w · g₂^e) = e(B, g₂)
```

The whole trick of blind issuance is to let the holder supply the `h₁^{ms}` factor *pre-computed and blinded*, so the issuer can build `B` without knowing `ms`.

**Step 1 — Holder builds the blinding commitment.**
The wallet picks a fresh random `s'` (the holder's share of the signature blinding) and computes

```
C = h₀^{s'} · h₁^{ms}          (in G1)
```

`C` is *perfectly hiding*: for any `ms` there is an `s'` making `C` any value, so `C` leaks nothing about `ms`. This `C` replaces the old Baby JubJub commitment as the issuance gate.

**Step 2 — Holder proves it knows what's inside `C`.**
The wallet attaches a Schnorr proof-of-knowledge `π` of the opening `(s', ms)` of `C` (a 2-exponent Schnorr over generators `h₀, h₁`). This stops a malicious holder from registering a `C` it can't open, and binds the holder to *one specific* `ms`. The wallet sends `(C, π)` to the issuer. (This is the same *role* your current Baby JubJub Schnorr plays — just moved to the BBS+ G1 generators.)

**Step 3 — Issuer blind-signs.**
The issuer verifies `π`. If it passes, it picks fresh random `e` and `s''` and computes

```
B = C · g₁ · h₀^{s''} · h₂^{m₂} · … · h_L^{m_L}
  = g₁ · h₀^{s' + s''} · h₁^{ms} · h₂^{m₂} · … · h_L^{m_L}      ← note: this is a valid B, but the issuer can't see the h₁^{ms} term's exponent
A = B^{1/(x + e)}
```

The issuer sends back `(A, e, s'')` together with the attribute values `m₂ … m_L` it inserted. **It never learned `ms`** — it only ever handled `C`, which hides it.

**Step 4 — Holder unblinds and verifies.**
The wallet reconstructs the full blinding `s = s' + s''` (it knows both halves) and the full

```
B = g₁ · h₀^{s} · h₁^{ms} · h₂^{m₂} · … · h_L^{m_L}
```

then checks the pairing `e(A, w · g₂^e) = e(B, g₂)`. If it holds, the wallet stores `σ = (A, e, s)` — a **completely ordinary BBS+ signature** over `(ms, attr₂, …, attr_L)`. There is nothing "blind" left in it; the blinding only protected `ms` *during* issuance.

**What each piece buys you.**

| Element | Purpose |
|---|---|
| `s'` (holder blinding) | Hides `ms` from the issuer inside `C` (perfect hiding). |
| Schnorr PoK `π` | Forces the holder to *know* `ms` and binds it to one value (no junk commitments, no later swap). |
| `s''` (issuer blinding) | Ensures the final `s` isn't fully holder-chosen — preserves BBS+ unforgeability. |
| `s = s' + s''` | The standard BBS+ signature blinding; neither party alone controls it. |

**End state.** The holder owns a normal BBS+ signature with `ms` at `message[0]`, and can later produce selective-disclosure proofs that keep `message[0]` **hidden** (Leg A in §3.3). The issuer holds no copy of `ms` and no constant tag for the user. This is exactly the property the revealed-commitment design could not provide.

> [!WARNING]
> `@mattrglobal/bbs-signatures` exposes only `blsSign` (plaintext sign) and `blsCreateProof`/`blsVerifyProof` — **it does not implement blind signing (steps 3–4 above) nor expose the generators `h_i`.** Implementing §3.2.1 requires the lower-level BBS+ flagged in §4. The IRTF BBS draft's *blind* variant and the `docknetwork/crypto-wasm-ts` library both implement this exact protocol if you don't want to hand-roll it on `@noble/curves`.

### 3.3 Authentication: a three-legged proof

**Leg A — BBS+ proof (BLS12-381).** "I hold an issuer signature over messages including a hidden `message[0] = ms`." Internally, a BBS+ proof of a hidden message *is* a Schnorr-style sigma protocol: it contains a response of the form `s_ms = ρ_ms + c·ms` (mod the BLS12-381 scalar order), where `ρ_ms` is fresh randomness. This `s_ms` term is the algebraic handle the link proof grabs onto. Randomized per session ⇒ unlinkable.

**Leg B — SNARK proof (BN254).** "I know `ms` (and its bits) such that `pseudonym = Poseidon(ms, nonce, domain)` and `nullifier = Poseidon(ms, domain)`." This is your existing circuit **minus the Baby JubJub commitment block** (lines 287–295 deleted) **plus** a bit-decomposition recomposition check. The circuit gets *smaller* (the `EscalarMulFix(253)` pair — the ~10k-constraint cost noted in [implementation_plan.md](file:///home/zunaed/Desktop/research/Halp_system/implementation_plan.md) — is gone).

**Leg C — the cross-group link proof.** "The `ms` in Leg A equals the `ms` in Leg B." Without this you have a pure mix-and-match hole (Alice's BBS+ + Bob's SNARK both verify). Leg C is the new binding mechanism that *replaces* both the revealed commitment and the `bbsFingerprint` heuristic.

### 3.4 How Leg C works (the cross-group equality proof)

The obstacle: Leg A's `ms` lives mod the BLS12-381 scalar order `r_BLS`; Leg B's `ms` lives mod the BN254 scalar order `r_BN`. These are different primes, so "equal" isn't even well-defined across them — unless the value is small enough to be unambiguous in both. The standard trick (ZKAttest; Chase–Ganesh–Mohassel "proofs of equality across groups") drops to **bits**, which are field-agnostic:

1. **Bound the secret.** Use a `≤ 251`-bit `ms` so the integer fits strictly below *both* `r_BLS` and `r_BN`. Then "same integer" is unambiguous. (Your `master-secret-manager` already produces a field-sized scalar; clamp it to 251 bits — see §4.6.)
2. **Bit-commit on both sides.** For each bit `b_i`:
   - BLS side: Pedersen commitment `B_i = b_i·G_bls + ρ_i·H_bls` with fresh `ρ_i`.
   - BN side: the bits go in as **private SNARK inputs**.
3. **Per-bit sigma proofs.** For each `i`, a small proof that (a) `B_i` opens to `0` or `1` (a standard 0/1 OR-proof, ~3 group elements), and (b) the BLS-side bit equals the BN-side bit.
4. **Glue to Leg A.** Pedersen is homomorphic: the verifier itself computes `Σ_i 2^i · B_i`, a commitment to `ms` on the BLS side, then checks a sigma proof that this equals the `ms` hidden inside the BBS+ proof (same group ⇒ easy equality-of-committed-values).
5. **Glue to Leg B.** Inside the circuit, `Num2Bits`-style booleanity (`b_i·(b_i−1)===0`) plus `ms === Σ 2^i·b_i` ties the same bits to the `ms` feeding the Poseidon pseudonym/nullifier. ~251 cheap constraints.

Now the chain is closed end-to-end:

```
BBS+ hidden ms ══ Σ2^i·B_i ══ bits b_0..b_250 ══ SNARK ms ══ pseudonym / nullifier
       (step 4)         (steps 2–3)         (step 5)
```

Every element (`B_i`, the sub-proofs, the BBS+ randomization) uses fresh per-session randomness ⇒ two logins share zero bytes ⇒ unlinkable. Forging the link requires breaking Pedersen binding ⇒ mix-and-match is cryptographically prevented.

### 3.5 One transcript (Fiat–Shamir)

All sigma challenges derive from **one** hash binding every leg together, plus the verifier's nonce:

```
challenge = H( BBS+ proof ‖ SNARK proof ‖ {B_i} ‖ link sub-proofs ‖ pseudonym ‖ nullifier ‖ domainHash ‖ sessionNonce )
```

This welds the three legs into one package (no splicing Leg A from another session) and kills replay. It supersedes the current `bbsFingerprint` "wax seal" (hybrid-proof-generator.ts lines 595–609), which only proves "this SNARK was made for some BBS+ proof" but says nothing about *which secret* it opens.

### 3.6 Unlinkability audit

Everything the verifier ever sees, and whether it repeats across domains/sessions:

| Value verifier sees | Constant across sessions/domains? |
|---|---|
| `pseudonym = Poseidon(ms, nonce, domain)` | No (per-session via nonce) |
| `nullifier = Poseidon(ms, domain)` | Per-domain only (by design, for revocation) |
| BBS+ proof | No (fresh randomization) |
| SNARK proof | No (fresh randomization) |
| Bit commitments `B_i` | No (fresh `ρ_i`) |
| Link sub-proofs | No (fresh randomness) |
| Revealed attributes | Only if the user opts to reveal identifying ones |

There is **no row that says "constant, visible everywhere"** — that row is exactly the one the revealed commitment occupied today. That is the whole fix. (The `nullifier` is intentionally per-domain-static so the verifier can ban it; it is *not* cross-domain linkable because `domain` differs.)

---

## 4. Implementation plan (mapped to this repo)

> [!WARNING]
> This is a **breaking change**: BBS+ message layout changes (`message[0]` becomes the `ms` scalar), the circuit's public inputs change, and a new proof object (Leg C) is added to the wire format. Full re-issuance + circuit recompile + trusted setup required.

> [!IMPORTANT]
> **The single biggest blocker.** `@mattrglobal/bbs-signatures` (used in [hybrid-proof-generator.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/hybrid-proof-generator.ts) line 28 and [hybrid-verifier.ts](file:///home/zunaed/Desktop/research/Halp_system/verifier-service/src/services/hybrid-verifier.ts) line 33) is a sealed box: `blsCreateProof`/`blsVerifyProof` do not expose the per-message sigma response `s_ms` that Leg C must hook into. To implement Option 1 you need a **lower-level BBS+** that exposes (or lets you reconstruct) the proof-of-knowledge transcript for `message[0]`. Options, in order of effort: (a) a hand-rolled BBS+ on `@noble/curves` BLS12-381 (noble is already in your stack); (b) a library exposing the sigma internals (e.g. the `docknetwork`/`crypto-wasm-ts` family). Decide this first — everything else depends on it.

### 4.1 Circuit — [halp-auth.circom](file:///home/zunaed/Desktop/research/Halp_system/circuits/halp-auth.circom)

**Remove:**
- The `BabyJubJubPedersenCommitment` template (lines 193–240) and its instantiation (lines 287–295).
- `commitmentX`, `commitmentY` public inputs (lines 249–250); drop from `main` (line 330).
- `blindingFactor` private input (line 259) — no longer needed in-circuit.
- `bbsFingerprint` public input (line 253) and its dummy constraint (lines 314–316) — Leg C replaces it.

**Add:**
- `signal input msBits[251];` (private) — the bit decomposition of `ms`.
- Booleanity + recomposition:
  ```circom
  var acc = 0;
  for (var i = 0; i < 251; i++) {
      msBits[i] * (1 - msBits[i]) === 0;   // each is a bit
      acc += msBits[i] * (2 ** i);
  }
  acc === masterSecret;                     // bits recompose to ms
  ```
- Keep `pseudonym` and `nullifier` blocks (lines 270–285) unchanged.

**New public input list** (the bit commitments `B_i` and link sub-proofs are verified *outside* the circuit in TS, not in Circom): `[pseudonym, nullifier, registryRoot, challenge, sessionNonce]` (5 signals; the link binding is enforced by the TS verifier tying `msBits` to the BBS+ side via the homomorphic sum).

> [!NOTE]
> Net constraint change vs. today: **−~10,000** (drop the two `EscalarMulFix(253)`) **+ ~251** (booleanity/recompose). The circuit gets cheaper. Requires `cd circuits && npm run build` (recompile + setup + export-keys).

### 4.2 New module — `wallet-sdk/src/link-proof.ts` (NEW)

The heart of Leg C. Implements:
- `decomposeBits(ms: bigint): number[]` — 251-bit little-endian.
- `commitBitsBLS(bits): { B: G1Point[], rho: bigint[] }` — Pedersen `B_i = b_i·G_bls + ρ_i·H_bls` using your existing `G1Operations` (still valid for BLS12-381; see [crypto-utils.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/crypto-utils.ts)).
- `proveBit(B_i, b_i, ρ_i, challenge)` / `verifyBit(...)` — 0/1 OR-proof.
- `proveEqualityToBBS(Σ B_i, s_ms, ...)` — equality between the homomorphic sum and the BBS+ hidden-message response (needs the low-level BBS+ transcript from §4 blocker).
- `buildTranscript(...)` — the unified Fiat–Shamir hash of §3.5.

Export it from [index.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/index.ts).

### 4.3 Issuance path (implements §3.2.1)

- [commitment-protocol.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/commitment-protocol.ts) — **rewrite from Baby JubJub to the BBS+ G1 blinding commitment.** `createCommitment()` → `C = h₀^{s'} · h₁^{ms}` over the issuer's BBS+ generators (step 1); `generateProof()` → 2-exponent Schnorr PoK of `(s', ms)` (step 2). Remove the Baby JubJub / `H_jub` code paths.
- **Blinded signing (step 3).** [bbs-plus-signer.ts](file:///home/zunaed/Desktop/research/Halp_system/issuer-service/src/services/bbs-plus-signer.ts) must compute `B = C · g₁ · h₀^{s''} · ∏_{j≥2} h_j^{m_j}`, `A = B^{1/(x+e)}`, and return `(A, e, s'')`. This is the part `@mattrglobal` does **not** expose → the low-level BBS+ decision in §4 lands here first.
- **Unblinding (step 4).** New wallet-side helper: combine `s = s' + s''`, reconstruct `B`, verify the pairing `e(A, w·g₂^e) = e(B, g₂)`, store `σ = (A, e, s)`.
- [commitment-verifier.ts](file:///home/zunaed/Desktop/research/Halp_system/issuer-service/src/services/commitment-verifier.ts) — verify the Schnorr PoK over `h₀, h₁` (not Baby JubJub); on success, hand off to the blind signer.
- [bbs-proof-utils.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/bbs-proof-utils.ts) — `credentialToMessagesWithCommitment()` becomes `credentialToMessagesWithSecret()`: `message[0]` is the 32-byte big-endian `ms` scalar, not `Cx||Cy`.

> [!NOTE]
> Because issuance now uses BBS+ G1 generators, **[public-parameters.json](file:///home/zunaed/Desktop/research/Halp_system/public-parameters.json) no longer needs Baby JubJub (or BLS12-381 Pedersen) generators at all** — the generators that matter are the BBS+ ones `h₀, h₁, …` (from the issuer's BBS+ public key) plus the fixed `G_bls, H_bls` pair the link proof (§4.2) uses for bit-commitments.

### 4.4 Wallet proof generation — [hybrid-proof-generator.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/hybrid-proof-generator.ts)

- `StoredCredential` (lines 169–181): drop `commitmentX/Y/Hex`; the credential no longer needs the commitment at presentation time. Keep `bbsSignature`, `issuerPublicKey`. `ms` comes from `MasterSecretManager`.
- `SnarkPublicInputs` (lines 112–126): remove `commitmentX/Y` and `bbsFingerprint`; final set = `{ pseudonym, nullifier, registryRoot, challenge, sessionNonce }`.
- `HybridAuthProof` (lines 96–107): remove `commitmentX/Y`; add `linkProof: LinkProof` and `bitCommitments: string[]`.
- `generateHybridProof()`:
  1. Generate **Leg A** with `message[0]` (the `ms` scalar) **HIDDEN** — `revealed` excludes index 0 (invert the current line 543 logic that *adds* 0).
  2. Generate **Leg C** via `link-proof.ts`: bit-commit `ms`, build OR-proofs, build the equality proof against Leg A's `s_ms`.
  3. Generate **Leg B** (SNARK) with `msBits` as private input; no commitment, no fingerprint.
  4. Derive all sigma challenges from the single transcript (§3.5).
- Delete `computeBbsFingerprint()` (lines 595–609).

### 4.5 Verifier — [hybrid-verifier.ts](file:///home/zunaed/Desktop/research/Halp_system/verifier-service/src/services/hybrid-verifier.ts)

- `verifySnarkProof()` (lines 332–394): public signals list drops `commitmentX/Y` and `bbsFingerprint` → 5 signals.
- `verifyBinding()` (lines 498–567): **replace entirely** with Leg C verification:
  1. Recompute the Fiat–Shamir transcript and check the challenge.
  2. Verify every bit OR-proof.
  3. Compute `Σ 2^i·B_i` and verify the equality proof against the BBS+ hidden-message response.
  4. (Circuit already guarantees `msBits` ⇒ `ms` ⇒ pseudonym/nullifier.)
- `verifyBBSProof()` (lines 427–486): the existing "commitment no longer revealed" comment (lines 442–446) is already aligned; just ensure index 0 is never expected in `revealedMessages`.
- `extractRevealedAttributes()` (lines 617–638): the `index === 0` skip (line 625) stays.

### 4.6 Master secret — [master-secret-manager.ts](file:///home/zunaed/Desktop/research/Halp_system/wallet-sdk/src/master-secret-manager.ts)

- Generate `ms` as a **≤251-bit** scalar (so it's unambiguously below both `r_BLS` and `r_BN`). This is the one hard constraint Leg C imposes; clamp/reject above `2^251`.
- `deriveContextPseudonym()` (BBS+-visible pseudonym over BLS12-381) — keep as-is.

### 4.7 snark-verifier.ts & proof-verification.ts

- [snark-verifier.ts](file:///home/zunaed/Desktop/research/Halp_system/verifier-service/src/services/snark-verifier.ts): `PublicInputs` → 5 signals; drop commitment/fingerprint.
- [proof-verification.ts](file:///home/zunaed/Desktop/research/Halp_system/verifier-service/src/routes/proof-verification.ts): `vcToMessages()` — `message[0]` is the `ms` scalar; never reveal it.

---

## 5. Cost summary

| Dimension | Current (reveal C) | Option 1 (hidden ms + link proof) |
|---|---|---|
| Mix-and-match prevention | public equality check (but leaks) | ZK equality proof (no leak) |
| Cross-domain unlinkability | ❌ `C` is a global tag | ✅ nothing constant revealed |
| Within-domain session unlinkability | partial | ✅ |
| Circuit constraints | + ~10k (Baby JubJub mul) | **− ~10k**, + ~251 (bit recompose) |
| Proof size | small | + ~251 OR-proofs (tens of KB) |
| Verifier work | string compare | verify ~251 sigma sub-proofs (tens of ms) |
| New crypto to build/audit | none beyond circomlib | cross-group link proof + low-level BBS+ |

The trade is deliberate: Option 1 moves the difficulty **out of the circuit** (which shrinks) and **into a custom sigma-protocol layer** you implement and security-review. For a system whose headline property is unlinkability, that is the right place for the cost to live.

---

## 6. Verification plan

1. **Circuit:** `cd circuits && npm run build`; confirm `commitmentX/Y` gone from `verification_key.json` public signal count (now 5); constraint count *drops*.
2. **Link-proof unit tests** (`wallet-sdk`):
   - bit decomposition round-trips (`Σ 2^i b_i === ms`);
   - each OR-proof verifies for valid bits, fails for non-{0,1};
   - equality proof passes for matching `ms`, **fails when BBS+ `ms` ≠ SNARK `ms`** (the mix-and-match test).
3. **Negative mix-and-match E2E:** take Alice's BBS+ proof + Bob's SNARK → Leg C equality proof must fail.
4. **Unlinkability E2E:** authenticate the same credential at two domains; diff every transmitted field → assert **no** field is byte-equal across the two sessions (except, by design, nothing — the `nullifier` differs because `domain` differs).
5. **Full flow:** issuance (blind-sign `ms`) → authentication (3 legs) → verify, via the frontend demo.

---

## 7. Decision needed before coding

The whole plan hinges on one choice: **which BBS+ implementation exposes the hidden-message sigma transcript** (and supports blinded signing). That is the §4 blocker and the first thing to resolve. Once chosen, the order is: (1) low-level BBS+ swap + blinded issuance, (2) `link-proof.ts`, (3) circuit slim-down, (4) wire-format + verifier updates, (5) tests.
