# HALP on BN254 vs HALP on BLS12-381: a plain-language comparison

Date: 2026-12-14.

This is the easy-to-read companion to [`leg-b-curve-migration.md`](leg-b-curve-migration.md), which holds the full details, line numbers and sources. Here we only explain **what the system looks like today, what it would look like after the move, and what changes for each part**.

Nothing here is built into the real system yet. The BLS12-381 version exists only as a prototype in `scratch/bls12381-legb-port-2026-12-13/` (called `P/` below). `T/` means `scratch/bls12381-legb-timing-2026-12-13/`.

---

## 1. The short version

- HALP proves three things at login. We call them **Leg A**, **Leg B** and **Leg C**.
- Today, Leg A uses the curve **BLS12-381**, but Leg B uses a different curve, **BN254**.
- In December 2026 the Ethereum Foundation said BN254 should be treated as **no longer safe**.
- So we want to move Leg B to **BLS12-381** as well. Then the whole system uses one curve family.
- The move is **mechanical, not a redesign**. The circuit does the same job with the same inputs and outputs. Mostly the "math settings" change.
- The price: logging in takes about **0.34 seconds longer** for the user, and the proof is about **309 bytes bigger**. Checking the proof on the server is just as fast. (Source: `T/results.json`.)
- What we gain: Leg B goes from "maybe 78–100 bits of security, now called insecure" to about **117–120 bits**.

---

## 2. A quick picture of HALP

When a user logs in to a website (a "relying party"), their wallet sends one bundle of proofs. Think of it as three locks that must all open together:

| Leg | What it proves, in plain words | Tool used |
|---|---|---|
| **A** | "I hold a valid credential from the issuer, and it contains my secret `ms`." | BBS signature proof |
| **B** | "From that same secret, I computed my pseudonym and my nullifier correctly, and I am **not on the banned list**." | Groth16 zero-knowledge circuit (`HalpAuth(20, 129)`) |
| **C** | "The secret inside Leg A and the secret inside Leg B are **the same number**." | A small "cross-group" proof |

`ms` is the user's master secret. It never leaves the wallet.

Leg C exists because Leg A and Leg B **do not speak the same math language today**. Each curve has its own number system ("field"), so a number in one world cannot be compared directly with a number in the other. Leg C is the translator.

---

## 3. System design: before and after

### 3.1 Today (BN254 for Leg B)

```
                       ┌──────────────────────── WALLET ────────────────────────┐
                       │                                                        │
 Issuer ── credential ─►  Leg A: BBS proof            world of BLS12-381        │
 (BLS12-381 key)       │        │                                               │
                       │        │  Leg C: cross-group proof                     │
                       │        │  "same ms in both worlds"                     │
                       │        ▼  (uses a Baby JubJub commitment)              │
                       │  Leg B: Groth16 proof         world of BN254           │
                       │   - Poseidon hash (BN254 version)                      │
                       │   - Baby JubJub curve inside the circuit               │
                       │   - challenge reduced "mod p" (BN254 number)           │
                       └──────────────────────────┬─────────────────────────────┘
                                                  │ one login bundle
                                                  ▼
       Verifier service ── checks A (BLS12-381) + B (BN254 pairing) + C
              │
              └── asks Registry: "is this nullifier banned?"
                   Registry = Merkle tree built with BN254 Poseidon

 Trusted setup for Leg B: Hermez's public BN254 "powers of tau" file
```

**Two curve families live side by side:** BLS12-381 for the credential, BN254 (with its helper curve Baby JubJub) for the circuit.

### 3.2 After the move (BLS12-381 for everything)

```
                       ┌──────────────────────── WALLET ────────────────────────┐
                       │                                                        │
 Issuer ── credential ─►  Leg A: BBS proof            world of BLS12-381        │
 (BLS12-381 key)       │        │                                               │
                       │        │  Leg C: cross-group proof (same protocol)     │
                       │        │  now uses a Jubjub commitment                 │
                       │        ▼                                               │
                       │  Leg B: Groth16 proof         ALSO world of BLS12-381  │
                       │   - Poseidon hash (BLS12-381 version)                  │
                       │   - Jubjub curve inside the circuit                    │
                       │   - challenge reduced "mod q" (same field as Leg A)    │
                       └──────────────────────────┬─────────────────────────────┘
                                                  │ one login bundle (+309 B)
                                                  ▼
       Verifier service ── checks A + B (both BLS12-381 pairing) + C
              │
              └── asks Registry: "is this nullifier banned?"
                   Registry = NEW Merkle tree built with BLS12-381 Poseidon

 Trusted setup for Leg B: our own BLS12-381 "powers of tau", run during R-3
```

**One curve family everywhere.** The boxes and arrows are the same. What changed is what is written inside them.

### 3.3 Why the boxes stay the same

The circuit keeps exactly the same "shape":
- same name and size settings, `HalpAuth(20, 129)`;
- the same **8 public inputs in the same order**, so the message format between wallet and verifier does not change;
- the same checks: ms is at most 129 bits, the nullifier keeps its 252-bit mask, the banned-list tree has 20 levels.

(Source: `docs/leg-b-curve-migration.md` §3.1 and §11.)

---

## 4. Side-by-side: what each part uses

| Part | Today (BN254 model) | After (BLS12-381 model) | What it means in plain words |
|---|---|---|---|
| Leg A credential | BLS12-381 | BLS12-381 | No change. Existing credentials keep working. |
| Leg B proof system | Groth16 on BN254 | Groth16 on BLS12-381 | Same kind of proof, safer curve. |
| Hash function in the circuit | Poseidon, BN254 settings (from circomlib) | Poseidon, BLS12-381 settings (we generated them) | Same recipe, different "ingredients". We checked ours equal the Poseidon authors' own published values. |
| Helper curve inside the circuit | Baby JubJub | Jubjub (the one Zcash uses) | Each pairing curve has its own matching "inner" curve. |
| Commitment generators G and H | Hand-picked Baby JubJub points | Derived by a public hash, anyone can recompute them | Removes an old worry that H might have a hidden shortcut ("not NUMS"). |
| Leg C (cross-group proof) | Baby JubJub side | Jubjub side; same protocol | Still needed. Gets one extra bit of safety margin for free. |
| Challenge number | Reduced mod p (BN254) | Reduced mod q (BLS12-381) | Leg A and Leg B now share one number system. |
| Banned-list registry | Merkle tree with BN254 Poseidon | New tree with BLS12-381 Poseidon | The old tree cannot be converted (see §6). |
| Trusted setup (phase 1) | Public Hermez BN254 file | We run our own BLS12-381 phase 1 | No ready-made BLS12-381 file works with our tool (snarkjs). Ours is cheap at our size. |
| Tools | circom 2.2.3, snarkjs 0.7.6 | Same tools, with `--prime bls12381` | No new software, but a small fork of circomlib. |
| JavaScript libraries | circomlibjs (BN254 only) | `@noble/curves` (already installed) | Swap one library for one we already have. |

---

## 5. Numbers side by side

All numbers measured on the same laptop (Intel i5-1235U) unless marked "estimate".

| What | BN254 (today) | BLS12-381 (after) | Change | Source |
|---|---|---|---|---|
| Circuit size (constraints) | 19,879 | 19,837 | slightly smaller | `P/r1cs-counts.json` |
| Time to build the Leg B proof | 588.7 ms | 929.6 ms | ×1.58, about +0.34 s | `T/results.json` |
| Time to check the Leg B proof | 9.4 ms | 9.8 ms | about the same | `T/results.json` |
| Leg B proof size (JSON) | 1,384 B | 1,693 B | +309 B | `T/results.json` |
| Time to compute the circuit's inputs (witness) | 50.6 ms | 51.3 ms | same | `P/witness-bench.json` |
| Whole login, user side | 756.9 ms | ≈ 1,098 ms (estimate) | about +0.34 s | `scratch/bench-phase1-2026-12-09/bench-results.json`; estimate from §9 of the migration doc |
| Whole login bundle | 3,608 B | ≈ 3,917 B (estimate) | +309 B | `docs/implementation-record.md` §9.2; estimate from §9 of the migration doc |
| Leg C size | 1,568 B | 1,568 B | same | `P/legc-params.json` |
| Leg C safety setting λs | 105 | 106 | +1 bit, free | `P/legc-params.json` |
| Proving key file (zkey) | 10,038,181 B | 14,270,324 B | about 40% bigger | `T/results.json` |

**In one sentence:** the user waits about a third of a second longer, the server does the same work, and the message grows by about 300 bytes.

### Security level (all are published or our own estimates, not measurements)

| Part | BN254 model | BLS12-381 model |
|---|---|---|
| Leg B curve | ≤ 100 bits; reports cite ≈ 78; EF says "insecure" | ≈ 117–120 bits |
| Helper curve (Leg C binding) | Baby JubJub ≈ 125 bits | Jubjub ≈ 126 bits |
| Leg A | BLS12-381 | unchanged |

"Bits of security" roughly means "an attacker needs 2 to that power steps". Each extra bit doubles the work. 128 is the usual target; neither model reaches it fully, but BLS12-381 is far closer than BN254. (Sources: web sources W12–W15 in the migration doc.)

---

## 6. What the move breaks (one time only)

Moving curves is like changing the lock on a building. People keep their ID cards, but some old records must be redone.

| What | Carries over? | Why |
|---|---|---|
| User credentials (Leg A) | **Yes** | Already on BLS12-381. |
| User master secret `ms` | **Yes** | It is just a number; it does not depend on the curve. |
| Pseudonyms at each website | **No**, they get new values | The hash function changed, so every output changes. Websites see each user as "new" once. |
| Nullifiers | **No**, new values | Same reason. |
| Banned list (registry) | **No**, must start a new one | The registry only stores old hash outputs. Without each user's secret it cannot recompute them with the new hash. Banned users will not volunteer to re-register. A real deployment needs a cut-over plan. |
| Trusted setup | **No**, redone in R-3 | Setups are tied to one curve. That is why the curve must be chosen **before** the R-3 ceremony. |

---

## 7. What does not change

- Leg A, issued credentials, and how `ms` is made.
- The circuit's job and its 8 public inputs (so the wire format stays).
- Leg C's protocol and its main settings (t = 128, λc = 16, R = 8).
- The time to compute the witness and the time to verify.
- The tools: circom 2.2.3 and snarkjs 0.7.6.
- **Privacy.** HALP's privacy claim does not depend on any curve (`docs/pq-claim.md`). The BN254 warning hurts soundness (someone forging a proof), not privacy (someone learning who you are).
- Ed25519 signatures used by the registry.

---

## 8. What the work looks like

| Step | Plain description | Effort (estimate) |
|---|---|---|
| Tools and build scripts | Tell circom and snarkjs to use BLS12-381 | 0.5 day |
| Poseidon | Ship the new hash settings, with tests that pin them | 2–3 days |
| Circuit | Swap in the forked circomlib parts (Jubjub, 255-bit checks) | 1–2 days |
| TypeScript code | Replace Baby JubJub with Jubjub, BN254 numbers with BLS12-381 numbers, update tests | 4–6 days |
| Leg C | Change one bound; λs rises to 106 by itself | 1 day |
| Trusted setup | Run our own phase 1 inside R-3 | 1–2 days (plus the ceremony itself) |
| Docs, benchmarks, paper tables | Rerun and update | 2–3 days |
| **Total** | | **about 12–18 working days** |

The prototype is already done. (Source: §10 of the migration doc.)

---

## 9. One gotcha worth knowing

If you only flip circom to `--prime bls12381` and change nothing else, **the circuit still compiles with no warning**, but it is wrong:
- it uses the BN254 Poseidon settings on the wrong field;
- it uses Baby JubJub's numbers on the wrong curve;
- one bit-check only understands 254 bits, but BLS12-381 numbers have 255, so it **rejects 55.2% of possible hash values**. In a test, 9 of 20 random users would have been unable to log in.

(Source: `P/field-width-tests.json`, `P/witness-bench.json`.)

That is why the port needs a small fork of circomlib, not just a compiler flag.

---

## 10. The bigger alternative (not recommended now)

There is a cleaner design called **LegoGroth16**. It would let Leg A and Leg B share the secret directly, so **Leg C and the helper curve disappear completely**.

| | Port (recommended) | LegoGroth16 |
|---|---|---|
| Leg C | stays | gone |
| Circuit size | 19,837 | about 13,674 (−31%) (proxy measurement, `P/r1cs-counts.json`) |
| Prove time | 875.8 ms | about 558 ms or a bit more (proxy, `P/nocommit-bench.json`) |
| Tools | the ones we have | new prover library, new link proof, new ceremony tool |
| Effort | about 12–18 days | about 3–6 weeks |

It is faster and simpler in the end, but it is a redesign. We keep it as future work.

---

## 11. Caveat

There are rumours that the BN254 news comes with a broader advance against elliptic curves, which might also weaken BLS12-381. If that turns out true, the gain from this move gets smaller, and Leg A, Jubjub and Ed25519 would be affected too. The move protects against BN254's **specific** weakness. It does not protect against a general break of elliptic curves. Privacy is unaffected either way.

---

## 12. Bottom line

| Question | Answer |
|---|---|
| Is the move possible? | Yes. A working prototype exists and its proofs verify. |
| Is it a redesign? | No. Same boxes, same arrows, same messages; new math settings inside. |
| What does the user notice? | Login is about 0.34 s slower. Pseudonyms change once. |
| What does the server notice? | Nothing in speed. It needs a new banned-list tree and a new verification key. |
| What do we gain? | Leg B goes from "declared insecure" to ≈ 117–120 bits, and the whole system uses one curve family. |
| When should we do it? | Before the R-3 trusted-setup ceremony, so the ceremony runs only once. |
