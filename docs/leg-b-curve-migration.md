# Leg B curve migration: BN254 → BLS12-381 (feasibility study)

Date: 2026-12-13.

**Status.** This is a study with a scratch prototype. Nothing in `wallet-sdk/src`, `circuits/`, the services or any other doc was changed. Nothing was committed. The only downloads are the Poseidon reference files you approved on 2026-12-13. They are in `P/downloads/` (§14).

**Update 2026-12-17: the port is implemented** (uncommitted), following §3–§6 and §9; `docs/implementation-record.md` §13 records it. A full login runs end to end on BLS12-381 with a dev-only key (the R-3 ceremony has not run). Measured the same day against a BN254 rerun, `RUNS=5` [M: scratch/bench-bn254-baseline-2026-12-17/bench-results.json, scratch/bench-bls12381-2026-12-17/bench-results.json]: 19,879 → 19,837 constraints; Groth16 prove 615.0 → 878.3 ms (×1.43); `groth16.verify` 11.1 → 11.9 ms (n = 50 in `bench-verifier-results.json`: 9.4 → 9.2 ms); Leg B JSON 1,384 → 1,695 B; prover total 779.9 → 1,046.8 ms. The estimates below (×1.58, ≈ 1,098 ms) were close; the measured figures replace them.

**Why.** On 2026-12-06 the Ethereum Foundation advised treating BN254 as insecure, even against classical attackers. It published no attack details (W13, W14).

HALP's privacy does not depend on any curve (`docs/pq-claim.md`). Soundness and revocation do depend on Leg B:
- Leg B is Groth16 on BN254 (`circuits/halp-auth.circom`, `HalpAuth(20, 129)`).
- Leg C's binding rests on Leg B's range check.

Leg A is already on BLS12-381. The R-3 multi-party ceremony is curve-specific, so the curve has to be decided first.

## How to read this document

**Paths**
- `P/` means `scratch/bls12381-legb-port-2026-12-13/`: this study's prototype. Its `README.md` lists the files and how to rerun them.
- `T/` means `scratch/bls12381-legb-timing-2026-12-13/`: the earlier timing-only run. It was reused, not rerun (§7 explains why).

**Tags**
- **[M: file]** — measured. The file holds the raw result. Script outputs (counts, checks, exact parameter arithmetic) are tagged M with their output file.
- **[E]** — our own estimate. The basis is stated next to it.
- **[E: Wn]** — a published estimate or figure from web source *n* (list at the end). It was checked only as far as the source shows.

**Machine and tools for every M:** Intel i5-1235U (12 threads), node v22.22.1, circom 2.2.3, snarkjs 0.7.6.

**Symbols**
- q: the BLS12-381 scalar field, `0x73eda753…00000001` (≈ 2^254.86).
- p: the BN254 scalar field (≈ 2^253.6).
- ℓ_J: Jubjub's prime subgroup order, ≈ 2^251.857 [M: P/jubjub-gens.json].
- ℓ_bj: Baby JubJub's prime subgroup order, ≈ 2^250.597 [M: P/legc-params.json].

## 0. Summary

**Feasible, and mechanical.** A correct port exists in `P/`: BLS12-381 Poseidon constants, Jubjub instead of Baby JubJub, and 255-bit field-width templates.
- It compiles to 19,837 constraints; BN254 is 19,879 [M: P/r1cs-counts.json].
- Its BLS12-381 Groth16 proofs verify, and it rejects every negative case tried [M: P/witness-bench.json].

**Cost**

| | BN254 | BLS12-381 | Source |
|---|---|---|---|
| Groth16 prove | 588.7 ms | 929.6 ms (×1.58) | [M: T/results.json] |
| Groth16 verify | 9.4 ms | 9.8 ms | [M: T/results.json] |
| Leg B proof JSON | 1,384 B | 1,693 B (+309 B) | [M: T/results.json] |
| Login prover total | 756.9 ms [M: scratch/bench-phase1-2026-12-09/bench-results.json] | ≈ 1,098 ms [E: §9] | — |

Witness generation does not change (ratio 0.95–1.01) [M: P/witness-bench.json].

**Poseidon.** Our BLS12-381 constants are exactly what the Poseidon authors' reference code produces [M: P/reference-check.json, P/reference-emulate.json]:
- they match the authors' published instances `x5_255_3` and `x5_255_5`: every constant, every matrix entry, and all eight test-vector outputs;
- at every width t = 2..17 they equal the output of the reference generator, including its MDS security algorithms 1–3;
- circomlib's round numbers meet both reference round calculators on BLS12-381, so its table carries over unchanged.

The reference code ran in plain Python, because SageMath did not fit on the disk (§2.2).

**Leg C** gains one bit of slack for free: λs goes from 105 to 106 at the same 1,568 B [M: P/legc-params.json].

**Setup.** No public BLS12-381 phase 1 is ready to use with snarkjs. Run our own; at power 15 that is cheap (§6).

**Security.** Leg B's estimate rises:
- from ≤ 100 bits [E: W12], which the advisory says is now lower;
- to about 117–120 bits [E: published, W15].

Jubjub stays at about 126 bits [E: Pollard rho]. Nothing reaches 128, and BLS12-381 may be weakened too (§12).

**Recommendation.** Port before R-3, and keep LegoGroth16 as future work (§12).

## 1. Toolchain

### What works

- **circom 2.2.3** `--prime bls12381` compiles the port and every variant [M: P/r1cs-counts.json].
- **snarkjs 0.7.6** runs these on bls12381:
  - `powersoftau new`, `contribute` and `prepare phase2`;
  - `zkey new`;
  - `groth16 prove` and `verify`.

  Sources: [M: T/results.json `setup`; P/witness-bench.json `groth16`; P/nocommit-bench.json].
- **The wasm witness calculator** that circom generates runs on BLS12-381 unchanged [M: P/witness-bench.json].

### Gaps

Each gap is a change to make; none blocks the port.

1. **circomlib 2.0.5 is BN254-specific** in templates the circuit uses.
   - `Num2Bits_strict` and `Bits2Num_strict` work on 254 bits (`bitify.circom:41-53`, `69-82`).
   - `AliasCheck` (`aliascheck.circom:24-33`) and `CompConstant` (`compconstant.circom:25-74`) have the same 254-bit limit.
   - `BabyAdd` and `BabyCheck` (`babyjub.circom:37-38`, `76-77`) hard-code Baby JubJub's a and d.
   - So do `MontgomeryAdd` and `MontgomeryDouble` (`montgomery.circom:94-98`, `126-130`).
   - `poseidon_constants.circom` holds BN254 constants.

   These files live under `circuits/node_modules/circomlib/circuits/`, so the port needs a vendored fork (§3).

   circom gives no warning. The unported circuit compiles on BLS12-381 with the same 19,879 constraints [M: T/README.md] and computes the wrong thing:
   - wrong Poseidon;
   - wrong curve;
   - 55.2% of field values rejected at the nullifier (§3.2).
2. **circomlibjs is BN254-only** (Poseidon and Baby JubJub). Three places use it:
   - `wallet-sdk/src/poseidon-hash.ts:11,21,43`;
   - `registry-service/src/services/indexed-merkle-tree.ts:13-30`;
   - `wallet-sdk/src/crossgroup-eq-bits.ts`.

   The replacement is `@noble/curves`, which is already installed: its `poseidon` with our constants, and `jubjub` from `misc.js`.
3. **Our own key handling is BN254-only.**
   - `wallet-sdk/src/vk-pin.ts:142-143` parses with n8q = 32.
   - `vk-pin.ts:170-182` uses the bn254 pairing check.
4. **Scripts hard-code the curve.**
   - `circuits/scripts/trusted-setup.js:124` has `getCurveFromName("bn128")`.
   - `build-circuit.sh:122` and the `package.json` compile script need `--prime bls12381`.
5. **No public phase-1 file** exists for BLS12-381 in snarkjs format (§6).

## 2. Poseidon

### 2.1 Every use of Poseidon

All of these must move together.

| Where | What | Width t |
|---|---|---|
| `halp-auth.circom` | `Poseidon2` (62-70): nullifier `Poseidon(ms, domainHash)` (321-323) and the Merkle levels (107) | 3 |
| `halp-auth.circom` | `Poseidon3` (76-85): pseudonym `Poseidon(ms, nonce, domainHash)` (304-308) and the non-membership leaf (178) | 4 |
| `wallet-sdk/src/poseidon-hash.ts` | circomlibjs (11, 21, 43); `hash2` and `hash3`; `deriveNullifier` (83-85); `domainHash` (121-125), which is one Poseidon over `domainChunks` (95-108: up to 16 chunks of 31 B, `DOMAIN_MAX_BYTES` at 88); `hashMany` (169-179); `hashBytes` (205-240, batches of 15) | 2-17 |
| `wallet-sdk/src/crypto-utils.ts` | `FIELD_MODULUS = p` (29), used at 76, 128, 135, 142 and 270; nullifier width and mask (67-68); `maskNullifier` (112-114) | — |
| `registry-service/src/services/indexed-merkle-tree.ts` | circomlibjs (13-30); `hash2` and `hash3` (37-54); empty leaf (62-67); uses at 161, 178, 209, 214, 448 and 451 | 3, 4 |
| `verifier-service/src/services/challenge-manager.ts` | `BN254_P` (109), because roots are Poseidon outputs; challenge sampling (22-31, 155-156); root check (297) | — |
| `wallet-sdk/src/auth-orchestrator.ts` | SNARK `challenge = SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod p` (18, 191, 269, 346); hex range checks (109-110, 134) | — |
| Nullifier mask | `Nf = low252(Poseidon(ms, domainHash))`. Circuit: `Num2Bits_strict` (327-328) and recomposition (332-338). `NonMembershipProof`: `Num2Bits(252)` (152-156) and `LessThan(252)` (159, 168) | — |

Notes on these uses:

- **Domain chunks.** Each 31-byte chunk is placed left-aligned in 32 bytes, read big-endian, and reduced modulo the field (`poseidon-hash.ts:93`). Reducing mod q keeps the encoding injective [E: a chunk c < 2^248 maps to 256·c mod q; 256 is invertible mod q, and two chunks differ by less than 2^248 < q].
- **The 2^252 mask and `LessThan(252)` stay.** circomlib's `LessThan(n)` asserts n ≤ 252 on any field (`comparators.circom:89-99`).
- **Nullifier entropy.** The masked nullifier keeps about 251.86 bits of min-entropy on BLS12-381 [E: log2(q/8); q/2^252 ≈ 7.2, so each 252-bit value has at most 8 preimages]. On BN254 it is about 251.6 bits.
- **Widths.** The circuit uses only t = 3 and 4. The TypeScript side needs t = 2..17, because `domainHash` takes up to 16 inputs.

### 2.2 Options for sound BLS12-381 parameters

#### Option P1: generate them with the reference method (recommended)

circomlib's BN254 constants come from the reference script `generate_parameters_grain.sage`:
- Grain LFSR round constants and a Cauchy MDS matrix;
- R_F = 8, with circomlib's R_P table (`poseidon.circom:75`).

We ran the same method over q.

**The generator is circomlib's method.**
- `P/lib-poseidon.mjs` combines noble's `grainGenConstants` with a BigInt port of circomlibjs's `poseidon_optimize_constants.js`.
- It regenerates circomlib's BN254 tables exactly for every t = 2..17: plain C and M, and optimized C, S, M and P [M: P/poseidon-params.json, `bn254RegenerationAllMatch`].

**It matches the Poseidon authors' own instances on q.** The reference files were downloaded with your approval on 2026-12-13 (§14).
- **Test vectors.** The reference `test_vectors.txt` lists perm([0, 1, 2]) for `x5_255_3` and perm([0, 1, 2, 3, 4]) for `x5_255_5`. Ours equal all 8 outputs; the first is `0x28ce1942…2a78a`. The BN254 controls `x5_254_3` and `x5_254_5` match too, 8 of 8. The EIP-5988 copy (W1) is byte-identical to the reference file. [M: P/reference-check.json]
- **Constants.** The reference instance files `poseidonperm_x5_255_3.sage` and `poseidonperm_x5_255_5.sage` list their round constants and MDS matrices. Ours are identical: 195 and 340 constants, and both matrices. The same holds for the two BN254 instance files. [M: P/reference-check.json]

As a control, our `x5_254_3` gives circomlib's well-known `Poseidon([1,2]) = 0x115cc0f5…189a` [M: P/reference-kat.json, P/poseidon-params.json].

**Every width goes through the reference generator.** SageMath was not installed: it needs several GB, and the disk had 2.2 GB free [M: P/downloads-manifest.txt]. Instead, `P/reference-emulate.py` runs the reference functions in plain Python:
- the Grain, round-constant, MDS and algorithm 1–3 functions of `generate_parameters_grain.sage`, verbatim;
- after the two rewrites Sage's preparser makes (`^^` to XOR, `^` to power);
- on a small GF(p) linear-algebra shim written for this check.

The shim was tested before use [M: P/reference-emulate.json `self_test`, `published_instances`]:
- it finds known eigenvalues;
- each failure path of algorithms 1–3 rejects a matrix built to fail it;
- the emulated generator reproduces all four published instances exactly.

Results on q, and on BN254's p as a control, for every t = 2..17 [M: P/reference-emulate.json, P/reference-check.json]:
- the first MDS matrix in the Grain stream passes algorithms 1–3, so the reference skips none;
- the round constants and MDS matrix equal ours (compared by SHA-256);
- the transposed matrix passes algorithms 1–3 too.

The shim is the one remaining trust assumption, because Sage itself never ran.

**Round numbers**

We ran both reference round calculators for the real primes [M: P/reference-emulate.json `round_numbers`]:
- `calc_round_numbers.py`;
- the round-number functions of the 2023 script `generate_params_poseidon.sage`, which adds the eprint 2023/537 bound (its lines 62–71).

Results:
- On q and on p, both give R_F = 8, with R_P = 56 for t = 2..5 and R_P = 57 for t = 6..17.
- `generate_parameters_grain.sage:4` says R_P is raised to the nearest multiple of t. Doing that gives circomlib's table (`poseidon.circom:75`) exactly, for every t on both fields.
- So the round numbers carry over to BLS12-381 unchanged, and circomlib's BN254 table also meets the 2023 bound.

**MDS matrix**

| Check | Widths | Result | Source |
|---|---|---|---|
| Reference algorithms 1–3 (`generate_parameters_grain.sage:197-315`), run through the shim | t = 2..17 | pass on the first matrix sampled, on q and on BN254's p; the transposes pass too | [M: P/reference-emulate.json] |
| Cauchy structure | t = 2..17 | pass, on q and on circomlib's BN254 control | [M: P/mds-wide.json] |
| Our Krylov check: no invariant subspace inside {x_0 = 0} for M^l, l ≤ 4t | t = 2..17 | pass, on q and on circomlib's BN254 control | [M: P/mds-wide.json] |
| Exhaustive square-submatrix check | t ≤ 5 | pass | [M: P/poseidon-params.json] |
| Irreducible minimal polynomial of M^l | t = 2..5 | fails for t = 2, 3 and 5 on q; also fails for circomlib's accepted BN254 t = 5 matrix | [M: P/poseidon-params.json] |

The last test is only a sufficient condition, so its failures are inconclusive. Our t = 3 matrix is the authors' own `x5_255_3` matrix, and it fails the test too.

Our Krylov check is the reference's algorithms 2 and 3 applied to the transposed matrix. The first row of the table covers the untransposed form.

#### Option P2: adopt a set already in production on BLS12-381 Fr

The production claim holds for these three, with caveats:
- **Filecoin's `neptune`** (Rust) is specialised to BLS12-381 and was audited by ADBK as compliant with the Poseidon paper. Secure round numbers are computed for arities 2, 4 and 8, that is t = 3, 5 and 9. It puts a domain tag in state[0] (W2).
- **Dusk's `dusk-poseidon`** (Hades252) has width 5 with 8 full and 60 partial rounds in the current source. Older docs say 59 (W3).
- **Tezos' OCaml `bls12-381` Poseidon128** has width 3 with 8 full and 56 partial rounds. That is one round fewer than the authors' `x5_255_3` (W4).

The limits:
- None of them covers t = 4, which the circuit's `Poseidon3` uses, or t = 2..17, which the TypeScript side uses.
- Each has its own conventions: domain tag, output slot, how constants are derived. We did not verify these.
- Adopting one means porting its constants into circomlib's optimized layout and matching its own test vectors.
- We did not verify that any production system uses the authors' exact `x5_255_3` or `x5_255_5`.

#### Verdict

P1:
- one method covers every width;
- it follows circomlib's code path, so the Poseidon template is unchanged and only the constants file changes;
- it equals the authors' published instances wherever they exist.

P2 buys pedigree only for widths HALP does not use.

### 2.3 How to test them

1. **Generator regression.** Regenerate circomlib's BN254 tables bit for bit (`P/poseidon-params.mjs`). Done [M: P/poseidon-params.json].
2. **Reference vectors and constants.** Compare with the reference `test_vectors.txt` and with the instance files `poseidonperm_x5_255_3.sage` and `poseidonperm_x5_255_5.sage`. Done: every output, constant and matrix entry matches [M: P/reference-check.json].
3. **Optimized form equals plain form.** 125/125 random inputs agree on q, at widths 2, 3, 4, 5 and 17 [M: P/poseidon-params.json].
4. **Circuit equals TypeScript.**
   - A witness built from TypeScript-computed public inputs passes.
   - A pseudonym computed with BN254 Poseidon is rejected.

   Source: [M: P/witness-bench.json].
5. **MDS and round numbers.** Run the reference generator with algorithms 1–3, and both reference round calculators, for t = 2..17.
   - Done in Python through the shim, in 55.2 s [M: P/reference-emulate.json].
   - Running the same under SageMath would take the shim out of the trust base. It needs several GB of disk.
6. **Freeze the constants.**
   - One script emits both the circom constants file and the TypeScript constants, and their SHA-256 hashes are pinned.
   - KAT unit tests go into `wallet-sdk/test`, for example Poseidon([1,2]) over q = `0x28ce1942…2a78a` [M: P/poseidon-params.json].
   - The registry imports the same module.

## 3. Circuit port

Everything in this section is implemented in `P/`. The line-level diffs are:
- `P/halp-auth-bls12381.diff`, 83 lines, against `circuits/halp-auth.circom`;
- `P/circomlib-bls12381.diff`, 185 lines, against circomlib 2.0.5.

### 3.1 Every change, by template and line

Line numbers are those of the shipped files.

| Where | Change | Why |
|---|---|---|
| `build-circuit.sh:122`, `package.json` compile script | add `--prime bls12381` | the field |
| circomlib `poseidon_constants.circom` | BLS12-381 constants (option P1). The template `poseidon.circom` is unchanged | §2 |
| `babyjub.circom:37-38` (`BabyAdd`), `76-77` (`BabyCheck`) | a = 168700, d = 168696 → a = −1, d = −10240/10241 | Jubjub. The addition formulas stay complete: a is a square and d is not [M: a, d in P/jubjub-gens.json] |
| `montgomery.circom:94-98` (`MontgomeryAdd`), `126-130` (`MontgomeryDouble`) | the same a and d; the templates derive A = 40962 and B = −40964 | Jubjub's Montgomery form [M: P/jubjub-gens.json] |
| `babyjub.circom:91-99` (`BabyPbk`) | not ported (HALP does not use it); comment added | its BASE8 is a Baby JubJub point |
| `escalarmulfix.circom` | unchanged | Segments stay at most 249 bits. Jubjub's larger order leaves more margin: log2 ℓ − 249 is about 2.9 bits instead of 1.6 [E] |
| `bitify.circom:41-53, 69-82`, `aliascheck.circom:24-33`, `compconstant.circom:25-74` | 255-bit versions (§3.2) | q has 255 bits |
| `halp-auth.circom:223-226` `BASE_G`, `230-233` `BASE_H` | Jubjub generators from `jubjub_findGroupHash("G" / "H", "HALP_PC_")` | The curve. Anyone can recompute them, so H is NUMS. This fixes the "H not NUMS" note (comment at 209-214; `docs/pq-feasibility-report.md:94`) |
| `:245-246` `Num2Bits(msBitWidth)`, `:248` `EscalarMulFix(msBitWidth, BASE_G)` | unchanged (129) | Leg C's binding needs this range check (§5) |
| `:255` `Num2Bits(253)`, `:258` `EscalarMulFix(253, BASE_H)` | 253 → 252 | r < ℓ_J < 2^252 |
| `:264` `BabyAdd` | unchanged; it is Jubjub through the fork | — |
| `:327-328` `Num2Bits_strict` on the nullifier hash | the 255-bit fork | without it, 55.2% of field values are rejected [M: P/field-width-tests.json] (§3.2) |
| `:332-338` low-252 recomposition; `:152-168` `Num2Bits(252)` and `LessThan(252)` | unchanged | §2.1 |
| `:91-124` `MerkleProof`, `:304-308` pseudonym, `:321-323` nullifier hash | unchanged; only the constants change | — |
| `:216` template name; comments at 209-214, 237-244, 382-389 | rename to Jubjub (optional); ℓ_J ≈ 2^251.86 | — |
| `:390` `main` | unchanged: `HalpAuth(20, 129)`, same 8 public inputs in the same order | the wire format stays |

### 3.2 255-bit `Num2Bits_strict`, `AliasCheck`, `CompConstant`

These are in `P/circomlib-bls12381/circomlib/circuits/`.

**The changes**
- **`Num2Bits_strict`:** `Num2Bits(254)` → `Num2Bits(255)`, output `out[255]`, AliasCheck over 255 bits.
- **`Bits2Num_strict`:** the same change, with 255 inputs.
- **`AliasCheck`:** `in[255]`. It compares against the field constant −1, which is q − 1, now using all 255 bits.
- **`CompConstant`:**
  - `in[255]`;
  - 128 two-bit chunks instead of 127. The last chunk holds only bit 254: `smsb = (i < 127) ? in[2i+1] : 0`;
  - `b = (1 << 129) − 1`;
  - `Num2Bits(137)` instead of 135;
  - output bit 128 instead of 127.

**Why `CompConstant` works.** Chunk i adds 2^129 − 2^i when `in`'s chunk is larger, 2^i when it is smaller, and 0 when they are equal. The sum stays below 2^136, and its bit 128 is the comparison result.

**Cost** [M: P/r1cs-counts.json, `fw_*` entries]
- `Num2Bits_strict`: 518 → 522 constraints (515 + 3 → 518 + 4).
- `Bits2Num_strict` (port): 267 constraints.

**Tests** [M: P/field-width-tests.json]
- circomlib's 254-bit `Num2Bits_strict`, run on BLS12-381:
  - rejects 2^254 − 1, 2^254, q − 1 and (q − 1) − 2^254 + 1;
  - accepts 1 and (q − 1) − 2^254.
- The 255-bit port accepts every one of these.
- The ported `Bits2Num_strict`:
  - rejects the aliases q, q + 1, x0 + q and 2^255 − 1;
  - accepts q − 1, x0 and 2^254.
- Share of F_q that the 254-bit template rejects: 55.2% (= 2^254/q). Share of values ≥ 2^254: 44.8%.
- In the full circuit, 9 of 20 random users had a raw nullifier hash ≥ 2^254. The port accepted all 9 [M: P/witness-bench.json].

### 3.3 Result

**Size** [M: P/r1cs-counts.json]

| | BLS12-381 port | Shipped BN254 circuit |
|---|---|---|
| Constraints | 19,837 (13,125 non-linear + 6,712 linear) | 19,879 (13,159 + 6,720) |
| Wires | 19,856 | 19,898 |
| Inputs | 8 public, 45 private | 8 public, 45 private |

Both fit the 2^15 domain [E: snarkjs needs a power of two ≥ constraints + public inputs + 1].

**Checks** [M: P/witness-bench.json]
- The honest witness passes `wtns.check`.
- Rejected:
  - a tampered pseudonym;
  - a tampered commitment;
  - ms = 2^129;
  - ms + ℓ_J, which opens the same commitment — `Num2Bits(129)` is what stops it;
  - an unmasked nullifier;
  - a pseudonym computed with BN254 Poseidon.
- Accepted: ms = 2^129 − 1 and ms = 0.

**BLS12-381 Groth16** (a development zkey from a single-party ptau)
- 3 of 3 proofs verify, and a tampered nullifier is rejected [M: P/witness-bench.json].
- In the later run, 5 of 5 verify [M: P/nocommit-bench.json].

## 4. TypeScript side

### 4.1 Replace `wallet-sdk/src/babyjub-noble.ts` with a Jubjub module

- **Curve.** Use `jubjub` from `@noble/curves/misc.js` (2.0.1, already installed). Its base field is q and its subgroup order is ℓ_J. a = −1, d = −10240/10241, cofactor 8 [M: P/jubjub-gens.json]. It replaces `P_BJ`, `L_BJ`, `A`, `D` and the hand-built curve (47-82).
- **Generators (93-99).** Use `jubjub_findGroupHash(utf8("G"), utf8("HALP_PC_"))`, and the same with `"H"`. This is Zcash's group hash: BLAKE2s with an 8-byte personalisation, cofactor cleared. Anyone can recompute it, so the generators are NUMS.
  - The values are in `P/jubjub-gens.json`. Both points are in the prime-order subgroup and neither has small order [M].
  - `selfCheck` (104-116) becomes a recomputation check.
- **`cL`, `mul`, `commit` (121-133).** The same API, over ℓ_J.
- **Encoding.** `pack`/`unpack` (146-185) follow circomlib's convention. Use noble's `toBytes`/`fromBytes` instead: 32 B, y little-endian, top bit set when x is odd (the Zcash encoding).
  - Round trips 200/200, bit layout 200/200, and the identity round-trips [M: P/encoding-check.json].
  - Points stay 32 B on the wire.
  - The decoder accepts an order-2 point [M: P/encoding-check.json], as Baby JubJub's does today. This is harmless [E]: the circuit pins C_bj = ms·G + r·H to the subgroup, and the Leg C equation then pins T_bj.

### 4.2 Other files

| File:lines | Change |
|---|---|
| `crossgroup-bounded.ts:113` `L_BJ`, `:172` `L_BITS = 250` | ℓ_J and 251 (§5) |
| `crossgroup-bounded.ts:146, 155, 163` `PARAMS_DEFAULT`, `CONSERVATIVE`, `BALANCED` | λs 105 → 106, 120 → 121, 113 → 114 [M: P/legc-params.json] |
| `crossgroup-bounded.ts:50-95` docstring | restate the conditions with ℓ_J |
| `crossgroup-bounded.ts:465` (`zRho < L_BJ`), `:477-479` (curve equation) | Jubjub |
| `crossgroup-bounded.ts:528-544` transcript `HALP_CROSSGROUP_V2` with `bj.pack` | `HALP_CROSSGROUP_V3` with the Jubjub encoding |
| `crossgroup-bounded.ts:576-618` serialize/deserialize | Jubjub 32-byte points; size unchanged |
| `crypto-utils.ts:29` `FIELD_MODULUS` | q. This changes `randomScalar` (73-77), `bytesToScalar` (127-129), and lines 135, 142 and 270. `MS_BITS` (54-55) and the 252-bit mask (67-68) do not change |
| `poseidon-hash.ts:11, 21, 43` | circomlibjs → noble `poseidon` with the generated BLS12-381 constants for t = 2..17. Same API; fix the comment at 93 |
| `auth-orchestrator.ts:18, 109-110, 134, 191, 269, 346` | reduce the challenge mod q; the "< p_BN254" checks become "< q". After the port, the SNARK challenge and Leg A's CFRG challenge live in the same field |
| `master-secret-manager.ts:179, 297` | comment and log text that name BN254 |
| `crossgroup-eq-bits.ts` | circomlibjs babyjub → Jubjub. It is the bit-decomposition baseline the paper compares against, so it must use the same curve |
| `vk-pin.ts:142-143, 170-182` | parse bls12381 keys (n8q = 48) and use the bls12381 pairing |
| `index.ts:15` | export the new module |
| `registry-service/src/services/indexed-merkle-tree.ts:13-30, 37-54, 62-67` | use the shared BLS12-381 Poseidon; recompute the empty-leaf and zero hashes |
| `verifier-service/src/services/challenge-manager.ts:22-31, 109, 155-156, 297` | q |
| `circuits/scripts/trusted-setup.js:124` | bls12381 |
| Benches: `e2e-halp.mjs` (32, 114-117, 131-134, 199, 309, 370-382), `bench-verifier.mjs`, `bench-emit-csv.mjs`, `gen-paper-tables.mjs:163, 377` | curve names, paths, labels |
| Tests: `circuit-bounds.test.mjs:68` (`bj.L_BJ + 5n`), `crossgroup-bounded.test.ts`, `master-secret.test.ts`, `wire-format.test.ts`, `vk-pin.test.mjs`, among others | Jubjub and q constants; add the new KATs |
| Keys and pins: `circuits/build/*` (the vk says `"curve": "bn128"`), `verifier-service/circuits/verification_key.sha256`, `wallet-sdk/circuits/verification_key.sha256`, `HALP_SYSTEM_OVERVIEW.md:101-102` | regenerate after R-3 |

`registry-auth.ts:106` (`NULLIFIER_BOUND = 2^252`) stays as it is: the 252-bit mask does not change.

### 4.3 What does not carry over [E]

- **Registry.** Stored nullifiers (bans) are `low252(Poseidon_BN254(ms, domainHash))`. The registry cannot recompute them on BLS12-381 without ms. So existing bans and the tree do not carry over, and a migration starts a new registry. The alternative — asking holders to re-derive and re-register — fails because banned holders would not do it. That is fine for the prototype; a deployment would need a cut-over plan.
- **Pseudonyms and nullifiers.** Domain hashes, pseudonyms and nullifiers all take new values, so relying parties see a one-time break in linkability.
- **What does carry over.** Credentials (Leg A, BLS12-381) and ms are unchanged. C_bj is fresh at every login anyway (`docs/pq-feasibility-report.md:94`).

## 5. Leg C

**Sources**
- The conditions in `crossgroup-bounded.ts:50-95`, the `PARAMS_*` sets (146-163) and `assertParams` (192-223).
- `docs/pq-feasibility-report.md` §2, rows 7–10 (69-72).
- `halp_legc_audit.md` is not on disk and not in git history (checked 2026-12-13). Its findings survive in that docstring and in the report.

**Conditions.** Their form is unchanged; only ℓ changes.
1. *No-wrap:* t + λc + λs + 1 ≤ L_BITS, where L_BITS is the largest w with 2^w < ℓ.
2. *Circuit bound:* 2^(t+λc+λs+1) + 2^(129+λc) < ℓ. The 129 is the circuit's `Num2Bits(129)` at `halp-auth.circom:245`.
3. *Challenge space:* R·λc ≥ 128.

**Re-derived for ℓ_J ≈ 2^251.857.** Source: [M: P/legc-params.json], which runs the exact checks of `assertParams` with ℓ swapped. All sets use t = 128.

| Set | Max λs, Baby JubJub | Max λs, Jubjub | Size (both curves) |
|---|---|---|---|
| DEFAULT: λc 16, R 8 | 105 | 106 | 1,568 B |
| BALANCED: λc 8, R 16 | 113 | 114 | 2,976 B |
| CONSERVATIVE: λc 1, R 128 | 120 | 121 | 22,688 B |
| λc 64, R 2 | 57 | 58 | 512 B |
| λc 128, R 1 | invalid | invalid | — |

What the table means:
- **L_BITS** goes from 250 to 251. z_ms still fits in 32 bytes and Jubjub points are still 32 B, so every size is unchanged.
- **The circuit bound** holds at DEFAULT: 2^251 + 2^145 < ℓ_J.
- **λc = 128 with R = 1 stays impossible.** Condition 2 needs 129 + λc < log2 ℓ, so λc ≤ 122 (121 on Baby JubJub). Condition 1 would also leave λs negative.
- **Statistical zero knowledge** improves from 2^−105 to 2^−106 per repetition [E: it is 2^−λs].

**Soundness** is unchanged in form [E]. The rational-witness analysis depends on λc and the 129-bit bound, and on ℓ only through conditions 1–2:
- the bounded proof alone allows a 2^−8 forgery;
- the circuit's `Num2Bits(129)` is the real range proof.

Keep `Num2Bits(msBitWidth)` at `halp-auth.circom:245` and `CIRCUIT_MS_BITS = 129` (`crossgroup-bounded.ts:179`).

**Code change.** Only `L_BITS` and `L_BJ` change. `maxLambdaS` (186) then yields 106 by itself [M: P/legc-params.json].

**Timing** was not measured [E]. Both curves run on noble's twisted-Edwards code over a 255-bit field, so Leg C time should stay close to today's. Rerun `bench-pic.js` after the port. `docs/pq-feasibility-report.md` §8 (line 466) already estimated about 1.5 KB and about 20 ms for a Jubjub route.

## 6. Setup: phase 1 and R-3

**Size needed:** power 15. 2^15 = 32,768, which covers 19,837 + 9 [E: snarkjs domain rule]. The timing run used power 15 [M: T/results.json].

**Today**, R-3 (`docs/defect-remediation-plan.md` §5, 152-171) uses Hermez's BN254 `powersOfTau28_hez_final_16.ptau` (155-156). That file is 75,580,568 B in `circuits/build/` [M: `ls -l circuits/build/`] and exists for BN254 only.

### Options

**A. Our own multi-party phase 1** (snarkjs, bls12381, power 15). This works today.
- Single-machine costs [M: T/results.json]:
  - `new`: 817 ms;
  - one contribution: 15,512 ms;
  - prepare phase 2: 281,654 ms, about 4.7 min, run once by the coordinator;
  - `zkey new`: 13,426 ms.
- The prepared ptau is 56,625,047 B [M: `ls` of the timing run's `pot_final.ptau`].

**B. Import Zcash's Powers of Tau.** This is BLS12-381, run in 2017–18, up to 2^21. It uses the ebfull/powersoftau format: a BLAKE2b hash chain with a random beacon at the end (W5, W6). Its fit with snarkjs is unverified:
- snarkjs has `powersoftau import response`, which was built for BN254 transcripts.
- Nobody has tested whether it reads Zcash's BLS12-381 files: point encoding, flags, sizes, and the 2^21 → 2^15 truncation.
- It needs a download, whose size is unknown until a file is chosen, and probably a converter.

**C. Import Filecoin's phase 1.** This is BLS12-381, built for a "circuit size of 100 million" (2^27 per secondary sources) (W7). It has the same unknowns as B, with much larger files.

**D. The Ethereum KZG ceremony.** This is BLS12-381 with 141,416 contributions (W8). It cannot be used:
- G1 powers go only up to 2^15 − 1.
- G2 powers go only from τ^0 to τ^64.
- It has no α or β terms.

Groth16 phase 1 needs τ^i in G2 up to 2^15 − 1, and those cannot be added without knowing τ [E].

### Recommendation: A

A contribution at power 15 takes each contributor about 15 s [M: T/results.json], so the R-3 participants can run phase 1 and phase 2 in the same ceremony. B could be added later as an extra anchor, if a converter exists.

### What changes in R-3 (§5 of the remediation plan)

1. **Step 1 (153-156).** The phase-1 file is our own (BLS12-381, power 15), with its own transcript, contributions and beacon. Verify it with `snarkjs powersoftau verify`.
2. **Steps 2 onward (157-171).** Every snarkjs step uses the bls12381 r1cs and ptau, and `trusted-setup.js:124` takes bls12381.
3. **Pins.** The `VK_SHA256` pins are regenerated: `HALP_SYSTEM_OVERVIEW.md:101-102` and the two `verification_key.sha256` files. `vk-pin.ts` must parse bls12381 keys.
4. **Order.** Decide the curve before Phase 9 of `docs/pq-migration-plan.md` (482-504, row 92), or the ceremony runs twice.
5. **Unchanged.** A ceremony still does not protect against a discrete-log break.

## 7. Prototype (scratch only)

The prototype is built in `P/`. `P/README.md` lists the files and the rerun commands.

| What | BN254 (shipped) | BLS12-381 | Source |
|---|---|---|---|
| Constraints | 19,879 | 19,837 (port) | [M: P/r1cs-counts.json] |
| Wires | 19,898 | 19,856 | [M: P/r1cs-counts.json] |
| Witness, `wtns.calculate`, constants t = 2..17 | 50.6 ± 2.9 ms | 51.3 ± 4.4 ms | [M: P/witness-bench.json, n = 20, interleaved] |
| Witness, `wtns.calculate`, constants t = 2..5 | 49.9 ± 2.9 ms | 47.3 ± 2.7 ms | [M: P/witness-bench.json] |
| Witness, execution only (t = 2..17 / 2..5) | 23.0 / 23.1 ms | 22.9 / 22.8 ms | [M: P/witness-bench.json] |
| wasm size (t = 2..17 / 2..5) | 2,354,737 / 1,063,483 B | 2,353,241 / 1,061,985 B | [M: P/witness-bench.json] |
| Groth16 prove | 588.7 ± 22.1 ms | 929.6 ± 63.7 ms (timing run); 875.8 ± 18.9 ms (port, n = 5) | [M: T/results.json; P/nocommit-bench.json] |
| Groth16 verify | 9.4 ± 1.7 ms | 9.8 ± 1.0 ms; 11.6 ± 0.7 ms (port) | [M: T/results.json; P/nocommit-bench.json] |
| Proof + public signals, JSON | 1,384 B | 1,693 B; 1,700 B (port) | [M: T/results.json; P/nocommit-bench.json] |
| zkey | 10,038,181 B | 14,270,324 B; 14,245,280 B (port) | [M: T/results.json; P/nocommit-bench.json] |

**The correct port does not change the timing picture.**
- Its prove time is within the timing run's spread: 875.8 against 929.6 ± 63.7 ms, measured in different sessions.
- So the timing run's ×1.58 stays the planning number, and the timing run was not repeated.
- Against the same BN254 number, the port run would give ×1.49, but that compares across sessions [E].

**Witness generation is the same speed** on both fields at matched constant coverage:
- `wtns.calculate` ratios: 0.95 and 1.01;
- execution-only ratios: 0.99 and 1.00.

Source: [M: P/witness-bench.json]. Witness times from other files used other sessions or methods; compare only within one file. Examples: 83.9 ms in T/results.json (one sample) and 56.0 ms in `docs/implementation-record.md` §9.2.

## 8. Alternative: same-group commit-and-prove (LegoGroth16)

> **Note, 2026-12-26.** The same-group idea of this section was built, but not with LegoGroth16: method A1 makes
> `ms` a committed public input of plain snarkjs Groth16 (the Crescent technique: γ2 = g2, `D = ms·IC_ms + v·δ1`,
> `C' = C − v·G1`), and a Schnorr equation that shares Leg A's response for `ms` links the two. No Rust prover,
> no new ceremony tool (the snarkjs phase-2 MPC still applies; it must also output δ1). Leg C, the Jubjub
> commitment, `Num2Bits(129)` and the rational-witness issue are gone, as listed below. Circuit 1,125 constraints;
> link 128 B; measured numbers in `docs/a1-migration.md` §4. The "Toolchain" and "Setup" paragraphs below apply to
> LegoGroth16 only. Decision: `docs/leg-c-decision.md`; checks: `docs/leg-c-checks.md`.

### The idea

Replace Groth16 with LegoGroth16 (Campanelli–Fiore–Querol, from the LegoSNARK paper) on BLS12-381.
- Its proof carries a Pedersen-style commitment D in G1 to chosen witness wires; here, ms.
- Leg A's BBS proof hides ms in the same group's scalar field.
- So the link becomes a same-group equality proof (Schnorr / Chaum–Pedersen).

These all go away:
- Leg C;
- Jubjub;
- the in-circuit commitment;
- the 129-bit bound;
- the rational-witness issue.

The paper already names this as future work (`paper/halp-eval-tables.tex:246-254`).

### Measured proxy

This is the port with the in-circuit commitment removed. It is not a protocol. Sources: [M: P/r1cs-counts.json, P/nocommit-bench.json].

| | Port | Port without the commitment |
|---|---|---|
| Constraints | 19,837 | 13,674 (−31.1%) |
| Wires | 19,856 | 13,694 |
| Domain | 2^15 | 2^14 [E: domain rule] |
| snarkjs Groth16 prove (n = 5, interleaved) | 875.8 ± 18.9 ms | 558.1 ± 11.4 ms (×0.64) |
| zkey | 14,245,280 B | 8,847,548 B |

LegoGroth16 adds work outside the R1CS: about one MSM over the committed wires, one more G1 element in the proof, and the link proof. So a real prover would sit somewhat above the proxy, and it would run on a different prover stack [E].

### Envelope effect [E]

- Leg C's 1,568 B [M: P/legc-params.json] and its prove and verify time disappear.
- The link adds roughly one G1 element and one or two scalars, about 80–150 B, if it is folded into the BBS proof's presentation header.
- `bbs-pseudonym.ts` already uses this pattern: it shares the nym secret's random scalar between two equations.

### Toolchain

- **snarkjs has no LegoGroth16.** It offers Groth16, PLONK and FFLONK (beta) [M: `snarkjs --help`, 0.7.6 in `wallet-sdk/node_modules`] (W16).
- **Dock's libraries.**
  - The Rust `legogroth16` crate proves Circom circuits (r1cs and wasm) on BLS12-381 (W11).
  - `@docknetwork/crypto-wasm-ts` exposes it to TypeScript through WASM (W9).
  - Dock already links BBS/BBS+ messages to LegoGroth16-committed witnesses; Circom 2 only (W9, W10).
  - The repo's last push was April 2025, per a third-party index (W17).
  - Adding it means an npm download, which needs your OK.
- **The link proof must be ours** [E]. Dock's BBS is its own implementation, based on "Revisiting BBS". It is not HALP's CFRG Blind BBS and pseudonym code (`wallet-sdk/src/bbs-cfrg*.ts`, `bbs-pseudonym.ts`).
- **Setup** [E]. LegoGroth16's CRS has extra elements that snarkjs's phase-2 MPC neither creates nor updates. Our search found no multi-party ceremony tool for LegoGroth16. R-3 would need new ceremony tooling.

### Effect on the paper

- The Leg C contribution would describe a design HALP no longer ships. This covers:
  - `halp-eval-tables.tex:173-186`, including "We claim the measurement" at 181;
  - the πC tables at 62-105;
  - "πC accounts for 44.13%" at 115 (the paper's measured figure, as printed).
- It would become a design-space comparison: the cross-group bounded proof against same-group commit-and-prove. The proxy above already measures the second side.
- Leg B's row (38) changes prover.
- The alias paragraph (233-244) and the 129-bit discussion go away.

### Verdict

LegoGroth16 is a redesign: a new prover stack, a custom link proof, new ceremony tooling and a restructured paper. It is 3–6 weeks of work [E], against days for the port. Not now.

## 9. Docs and bench impact

### Numbers after the port [E]

Basis: today's values plus the measured BLS12-381 deltas from T/results.json (prove +340.9 ms, verify +0.4 ms, JSON +309 B).

| | Today (after Phase 1) | After the port | Measured 2026-12-17: BN254 rerun → BLS12-381 |
|---|---|---|---|
| Groth16 prove | 593.0 ± 14.7 ms | ≈ 934 ms | 615.0 ± 22.9 → 878.3 ± 18.5 ms |
| Prover total | 756.9 ms | ≈ 1,098 ms | 779.9 → 1,046.8 ms |
| Groth16 verify | 10.9 ± 1.7 ms | ≈ 11 ms | 11.1 ± 1.2 → 11.9 ± 0.8 ms |
| Verifier total | 112.6 ms | ≈ 113 ms | 115.3 → 111.8 ms |
| Leg B proof JSON | 1,384 B | 1,693 B | 1,384 → 1,695 B |
| Envelope | 3,608 B | ≈ 3,917 B (656 + 1,568 + 1,693) | 3,608 → 3,919 B |

The last column is measured, `RUNS=5`, both runs on the same day and machine [M: scratch/bench-bn254-baseline-2026-12-17/bench-results.json, scratch/bench-bls12381-2026-12-17/bench-results.json]. The rest of the run (verifier alone, Leg C points, CSVs) is in `docs/implementation-record.md` §13.3.

The "Today" column comes from `docs/implementation-record.md` §9.2 (700-716) [M: scratch/bench-phase1-2026-12-09/bench-results.json].

### What changes, by file

*2026-12-17:* done for every file below except `paper/halp-eval-tables.tex`, whose prose waits for your OK
(`docs/implementation-record.md` §13.6 lists the statements). Point-in-time documents (`pq-feasibility-report.md`,
the frozen baseline in `pq-claim.md` §6) got dated notes instead of rewrites.

**`docs/pq-migration-plan.md`**
- D3 (14): the ceremony "runs once" only if the curve is fixed first.
- Leg B row (60): "19,879 constraints, single-party zkey" → 19,837 on BLS12-381 [M: P/r1cs-counts.json].
- Line 68: "≈ 790 ms" → about 1.1 s [E: §9].
- Phase 9 row (92) and the Phase 9 section (482-504): phase 1 is our own.
- Line 402: "mod p_BN254" → mod q.
- Risk row (569).

**`docs/pq-claim.md`**
- Assumption 4 (33-35): "circomlib BN254 Poseidon (width 3 and 4)" → Poseidon over the BLS12-381 scalar field: `x5_255_3` and its t = 4 sibling.
- The §6 baseline (155-160) needs a rerun. Today it shows 56.6 + 620.1 ms, 11.2 ms and 1,387 B, with totals 791.0 ms, 110.7 ms and 3,595 B [M: scratch/bench-baseline-2026-12-09/bench-results.json, per `docs/implementation-record.md` §9.2].
- The privacy claim does not depend on the curve and stands.

**`docs/pq-feasibility-report.md`**
- §2 rows 7–10 (69-72): the Leg C ceilings rise by one.
- Line 94 ("H_jub is not NUMS"): fixed.
- Line 314: constraint counts.
- §8 (436-480): the Jubjub route becomes the default curve, so zk-promises shares HALP's field.
- §9 risks (486-499).

**Other docs**
- `docs/implementation-record.md` §9.2: add an "after the port" column.
- `docs/defect-remediation-plan.md` §5 (152-171): as in §6 above.
- `HALP_SYSTEM_OVERVIEW.md`:
  - VK_SHA256 at 101-102;
  - `low252(H + p)` in the R-1 row at 328 (p becomes q);
  - the R-3 item at 395.

**`paper/halp-eval-tables.tex`** (generated by `wallet-sdk/gen-paper-tables.mjs`)
- Caption (27): Baby JubJub → Jubjub.
- Leg B row (38): "Groth16 (BN254, 19,879 constraints)", 617.1 ms / 9.5 ± 1.0 ms / 1,309 B [M: as printed; generated from `eval_figures/data/*.csv`].
- Totals (43).
- The envelope table (113-129).
- ℓ_bj at 157-159 → ℓ_J ≈ 2^251.86.
- No-wrap "≤ 250" at 191 → 251.
- The closed form at 198-204 and "λs = 88" at 201. These are already stale: the code ships 105, and its formula is `maxLambdaS`.
- "Roughly 126-bit security" for BLS12-381 at 223; published estimates say 117–120.
- The alias paragraph (233-244) and the LegoGroth16 paragraph (246-254).

These tables are already stale against Phase 1: 1,552 B where the code now gives 1,568 B [M: P/legc-params.json], and 617.1 ms where §9.2 now shows 593.0 ms [M: scratch/bench-phase1-2026-12-09/bench-results.json].

**Bench rerun after the port.** Run `e2e-halp.mjs`, `bench-pic.js` and `bench-verifier.mjs`, then `bench-emit-csv.mjs` and `gen-paper-tables.mjs`. Set `BENCH_OUT_DIR` under `scratch/` for all of them.

## 10. Effort estimate

[E] These are person-days for one developer who knows the code. They exclude the ceremony's calendar time.

| # | Item | Effort | Notes |
|---|---|---|---|
| 1 | Toolchain, build scripts | 0.5 d | — |
| 2 | Poseidon: constants module, KATs, registry switch, reference checks | 2–3 d | the reference checks already pass in the prototype (§2.2); they move into `wallet-sdk/test` |
| 3 | Circuit and circomlib fork, circuit tests | 1–2 d | the prototype exists |
| 4 | TypeScript: Jubjub module, `crypto-utils`, `poseidon-hash`, orchestrator, verifier, `vk-pin`, tests | 4–6 d | the largest item: many tests pin BN254 and Baby JubJub constants |
| 5 | Leg C re-parameterisation, tests, `bench-pic` | 1 d | — |
| 6 | Our own phase 1, R-3 procedure update, dry run | 1–2 d | the ceremony itself is an operational step |
| 7 | Prototype | done | — |
| 8 | LegoGroth16, if chosen instead of the port | 3–6 weeks | new prover stack, link proof, ceremony tooling, paper |
| 9 | Docs, bench rerun, paper tables | 2–3 d | — |
| | **Port total (items 1–7 and 9)** | **≈ 12–18 d** | — |

## 11. What stays unchanged

- Leg A (CFRG BBS on BLS12-381), issued credentials, and ms (128-bit) with its derivation.
- The circuit's statement and interface:
  - `HalpAuth(20, 129)`, with the 8 public inputs in the same order;
  - `Num2Bits(129)`, the 252-bit nullifier mask and `LessThan(252)` (and `registry-auth.ts:106`);
  - the indexed Merkle tree with 20 levels.
- Leg C's protocol, its parameters t = 128, λc = 16 and R = 8, and its 1,568 B size [M: P/legc-params.json]. λs gains one bit.
- Witness time and verifier time.
- circom 2.2.3, snarkjs 0.7.6, and the Poseidon template code.
- The post-quantum privacy claim (`docs/pq-claim.md`), which assumes no curve.
- Ed25519 registry signatures (G-1b).

## 12. Security gain, caveat, recommendation

### Security estimates

| Component | Today | After the port |
|---|---|---|
| Leg B (Groth16 pairing curve) | BN254: ≤ 100 bits, because of exTNFS [E: W12]. Since 2026-12-06 the EF says to treat it as insecure; reports cite Buterin's ≈ 78-bit estimate. No attack has been published, and some experts are skeptical [E: W13, W14] | BLS12-381: ≈ 117–120 bits [E: the published range given with the task. ≈ 120 appears in arXiv:2212.01855, which used Guillevic's estimator (W15); the source for 117 was not found in this session] |
| In-circuit commitment (Leg C binding) | Baby JubJub: ≈ 125.1 bits [E: Pollard rho, ½·log2(π·ℓ/4)] | Jubjub: ≈ 125.8 bits [E: same formula; this is the "≈ 126" usually quoted] |
| Leg A (BBS, issuer key) | BLS12-381 | unchanged |

**Gain.** Leg B moves from "≤ 100, possibly ≈ 78" to about 117–120 bits: at least 17 bits by published estimates [E: 117 − 100]. The commitment curve stays at about 126 bits. Neither reaches 128.

### Caveat

The rumours that came with the advisory describe a general elliptic-curve weakening that would leave BLS12-381 "no longer comfortably safe". If they are true:
- the port's gain shrinks or disappears;
- Leg A's issuer key, Jubjub and Ed25519 are exposed too;
- a ceremony helps against none of it.

The port protects against BN254's specific weakness, its small embedding field. It does not protect against a general advance on elliptic-curve discrete logs. Privacy is unaffected either way (`docs/pq-claim.md`).

### Recommendation

1. **Port Leg B to BLS12-381 with Jubjub and option-P1 Poseidon, before R-3 and Phase 9.**
   - The cost is measured and modest: the prover takes about 0.34 s more, the proof JSON grows by 309 B, and the verifier is unchanged [M: T/results.json].
   - The change is mechanical.
   - It puts all three legs on one curve family and removes the mod-p challenge reduction.
2. **The Poseidon validation is done.** At every width our constants equal the reference code's output, and circomlib's round numbers meet both reference calculators [M: P/reference-check.json, P/reference-emulate.json]. A shim stood in for SageMath; rerun under SageMath when a machine with enough disk is at hand.
3. **Run phase 1 ourselves** as part of R-3.
4. **Keep LegoGroth16 as future work.** The measured proxy (31% fewer constraints, ×0.64 prove time) [M: P/r1cs-counts.json, P/nocommit-bench.json] supports the paper's future-work paragraph.
5. **If the BLS12-381 rumour is confirmed**, revisit the choice of pairing curve before the ceremony.

## 13. Follow-ups noticed (not fixed here)

- **`verifier-service/src/services/snark-verifier.ts:226-243`.** The fallback parser labels proofs `curve: 'bls12381'` while it reads 64-hex (BN254-sized) chunks. That is wrong today and would still be wrong after the port.
- **`halp_legc_audit.md`** is referenced in notes but exists neither in the repo nor in its history.
- **`paper/halp-eval-tables.tex` is stale against Phase 1.** As printed, it still uses λs = 88, 1,552 B and the extraction-ceiling closed form, and it says "126-bit" for BLS12-381.

## 14. Downloads

### Downloaded on 2026-12-13, with your approval

Everything is in `P/downloads/`, one folder per source. `P/downloads-manifest.txt` lists the URL, size, SHA-256 and fetch time of each file.

From the reference repository (W18), commit `208b5a16` of 2023-05-02, folder `code/`, into `P/downloads/hadeshash-208b5a16/`:
1. `test_vectors.txt`;
2. `calc_round_numbers.py`;
3. `generate_parameters_grain.sage`;
4. `generate_params_poseidon.sage`: the 2023 all-in-one script, which holds the eprint 2023/537 bound;
5. `poseidonperm_x5_255_3.sage` and `poseidonperm_x5_255_5.sage`: the BLS12-381 instances, with their constants;
6. `poseidonperm_x5_254_3.sage` and `poseidonperm_x5_254_5.sage`: the BN254 controls.

The request named only items 1–3. Items 4–6 are small text files from the same folder, used for the same checks.

From EIP-5988 (W1), into `P/downloads/eip-5988/`: `test_vectors.txt`, byte-identical to the reference copy.

In total that is 9 files and 138,776 B [M: P/downloads-manifest.txt]. Nothing was installed. No downloaded script ran as a whole: only the function definitions ran, as §2.2 describes.

### Not downloaded

1. **SageMath.** The approved list included it. It was not installed, because it needs several GB and the disk had 2.2 GB free [M: P/downloads-manifest.txt]. The shim of §2.2 stands in for it.
2. **A Zcash or Filecoin BLS12-381 phase-1 transcript**, only if options B or C of §6 are wanted. This needs your approval. The size depends on the file.
3. **`@docknetwork/crypto-wasm-ts`**, only if LegoGroth16 is pursued. This needs your approval.

## Web sources

Sources 1 and 18 were downloaded on 2026-12-13 (§14). The others were read through search results only.

1. EIP-5988 copy of the Poseidon reference test vectors: <https://eips.ethereum.org/assets/eip-5988/test/poseidon/test_vectors.txt>. Downloaded; byte-identical to the reference copy.
2. neptune: <https://docs.rs/crate/neptune/7.0.0>, <https://docs.rs/crate/neptune/8.1.0/source/src/poseidon.rs>.
3. dusk-poseidon: <https://docs.rs/crate/dusk-poseidon/0.42.0/source/src/hades.rs>; dusk-hades: <https://docs.rs/dusk-hades/>.
4. OCaml bls12-381 Poseidon128: <https://ocaml.org/p/bls12-381/3.0.1/doc/Bls12_381/Poseidon128/index.html>.
5. ebfull/powersoftau: <https://www.github.com/ebfull/powersoftau>, <https://docs.rs/powersoftau>.
6. Zcash trusted-setup notes (secondary): <https://dannywillems.github.io/librustzcash/trusted-setup>.
7. Filecoin: <https://filecoin.io/blog/participate-in-our-trusted-setup-ceremony>, <https://filecoin.io/blog/posts/trusted-setup-complete>.
8. Ethereum KZG ceremony: <https://www.github.com/ethereum/kzg-ceremony-specs>, <https://blog.ethereum.org/2024/01/23/kzg-wrap>.
9. Dock crypto-wasm-ts: <https://www.github.com/docknetwork/crypto-wasm-ts>.
10. Dock blog, Circom integration: <https://blog.dock.io/circom-language-integration/>.
11. legogroth16 crate: <https://rust-digger.code-maven.com/crates/legogroth16>.
12. CFRG pairing-friendly curves draft: <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-pairing-friendly-curves>.
13. EF advisory coverage: <https://www.theregister.com/a/5314941>, <https://forklog.com/en/ethereum-foundation-says-bn254-curve-behind-tornado-cash-is-insecure/>.
14. <https://www.techtimes.com/articles/332287/20261207/tornado-cash-users-told-withdraw-ethereum-foundation-calls-bn254-elliptic-curve-insecure.htm>.
15. Survey of pairing-friendly curves (arXiv:2212.01855): <https://arxiv.org/pdf/2212.01855>.
16. snarkjs: <https://github.com/iden3/snarkjs>.
17. Third-party index of crypto-wasm-ts (last push date): <https://awesome.ecosyste.ms/projects/github.com%2Fdocknetwork%2Fcrypto-wasm-ts>.
18. Poseidon reference implementation, the authors' repository: <https://extgit.isec.tugraz.at/krypto/hadeshash>, commit `208b5a164c6a252b137997694d90931b2bb851c5`, folder `code/`. The old host `extgit.iaik.tugraz.at` redirects there. Downloaded.
