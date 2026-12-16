# Leg B on BLS12-381: correct port, scratch prototype (2026-12-13)

This folder backs `docs/leg-b-curve-migration.md`. Nothing here touches `wallet-sdk/src`,
`circuits/` or any service. The Poseidon generator is `@noble/curves` 2.0.1 `grainGenConstants`
and Jubjub is `@noble/curves/misc.js`, both already in `wallet-sdk`.

The only downloads are the Poseidon reference files in `downloads/`, approved on 2026-12-13.
`downloads-manifest.txt` lists their sources, sizes and hashes.

The earlier timing run, `scratch/bls12381-legb-timing-2026-12-13/`, recompiled the unchanged
circuit with `--prime bls12381`, so its proofs did not verify. This folder is the correct port:
- Poseidon constants for the BLS12-381 scalar field;
- Jubjub instead of Baby JubJub;
- 255-bit field-width templates.

Its proofs verify.

## Files

| File | What it is |
|---|---|
| `lib-poseidon.mjs` | Shared library. Reference-method Poseidon constants for any prime (Grain LFSR, Cauchy MDS). Also a BigInt port of circomlibjs's constant optimizer, MDS checks, and a writer for the circom constants file. |
| `poseidon-params.mjs` → `poseidon-params.json` | Regenerates circomlib's BN254 tables (t = 2..17) and checks them. Checks hash equality, runs the MDS checks for t ≤ 5, and writes the KATs. Writes the BLS12-381 constants file (t = 2..5). |
| `reference-kat.mjs` → `reference-kat.json` | Full permutation outputs for the reference instances `x5_254_3`, `x5_254_5`, `x5_255_3` and `x5_255_5`. |
| `downloads/`, `downloads-manifest.txt` | The Poseidon reference files: `hadeshash-208b5a16/` from the authors' repository, and `eip-5988/` with the EIP-5988 copy of `test_vectors.txt`. The manifest gives each file's URL, size, SHA-256 and fetch time, and the disk space that ruled out SageMath. |
| `reference-emulate.py` → `reference-emulate.json` | Runs the reference code without SageMath. It runs the function definitions of `calc_round_numbers.py`, the round-number functions of `generate_params_poseidon.sage`, and the Grain, MDS and algorithm 1–3 functions of `generate_parameters_grain.sage`, the last on a small GF(p) shim with a self-test. Covers t = 2..17 on BLS12-381 and BN254. |
| `reference-check.mjs` → `reference-check.json` | Compares our generator with the downloads: the test vectors, the four instance files' constants, and the emulated reference output at every width. |
| `mds-wide.mjs` → `mds-wide.json` | Cauchy-structure and invariant-subspace checks for every width the TypeScript side uses (t = 2..17). |
| `gen-constants.mjs` | Writes a circom constants file for any width range. CLI: `node gen-constants.mjs <bls12381\|bn254> <tmin> <tmax> <out>`. |
| `jubjub-gens.mjs` → `jubjub-gens.json` | NUMS generators `G` and `H` from `jubjub_findGroupHash(tag, "HALP_PC_")`, plus the curve facts (order, cofactor, a, d, Montgomery A and B). |
| `encoding-check.mjs` → `encoding-check.json` | The 32-byte Jubjub encoding that noble uses (the Zcash encoding): round trip, bit layout, identity, and an order-2 point. |
| `circomlib-bls12381/` | A copy of the 11 circomlib 2.0.5 files the circuit includes. The edits are in `circomlib-bls12381.diff`. |
| `halp-auth-bls12381.circom` | The ported circuit. The line diff against `circuits/halp-auth.circom` is `halp-auth-bls12381.diff`. |
| `halp-auth-bls12381-nocommit.circom` | Sizing variant only: the port without the in-circuit commitment. Used for the LegoGroth16 discussion. |
| `field-width-tests/` + `field-width-tests.mjs` → `field-width-tests.json` | Boundary tests for `Num2Bits_strict` and `Bits2Num_strict`, comparing circomlib's 254-bit version with the 255-bit port. |
| `build.sh` | Compiles every variant into `BUILD_DIR` and regenerates the two diffs. |
| `r1cs-counts.mjs` → `r1cs-counts.json` | Constraint and wire counts of every variant, read from the `.r1cs` files. |
| `witness-bench.mjs` → `witness-bench.json`, `.log` | Correctness checks on the port: honest witness, negative cases, boundaries. Witness timing against BN254, and a Groth16 sanity check. |
| `nocommit-bench.mjs` → `nocommit-bench.json` | Groth16 prove and verify on BLS12-381, the port against the no-commitment variant. |
| `legc-params.mjs` → `legc-params.json` | Leg C parameter limits on Baby JubJub and on Jubjub. Uses the same checks as `assertParams`. |

## Rerun

Run from the repo root. `BUILD_DIR` defaults to this session's scratchpad.

```bash
bash scratch/bls12381-legb-port-2026-12-13/build.sh
```

```bash
node scratch/bls12381-legb-port-2026-12-13/r1cs-counts.mjs
```

```bash
node scratch/bls12381-legb-port-2026-12-13/field-width-tests.mjs
```

```bash
node scratch/bls12381-legb-port-2026-12-13/reference-kat.mjs && node scratch/bls12381-legb-port-2026-12-13/mds-wide.mjs
```

Run with `python3 -I`, because the script reads downloaded files:

```bash
python3 -I scratch/bls12381-legb-port-2026-12-13/reference-emulate.py scratch/bls12381-legb-port-2026-12-13/downloads/hadeshash-208b5a16 circuits/node_modules/circomlib/circuits/poseidon.circom scratch/bls12381-legb-port-2026-12-13/reference-emulate.json
```

```bash
node scratch/bls12381-legb-port-2026-12-13/reference-check.mjs
```

```bash
RUNS=20 PTAU=/path/to/bls12381_prepared_power15.ptau node scratch/bls12381-legb-port-2026-12-13/witness-bench.mjs
```

```bash
RUNS=5 PTAU=/path/to/bls12381_prepared_power15.ptau node scratch/bls12381-legb-port-2026-12-13/nocommit-bench.mjs
```

```bash
node scratch/bls12381-legb-port-2026-12-13/legc-params.mjs
```

`PTAU` was the timing run's single-party file, `pot_final.ptau`: power 15, phase 2 prepared,
56,625,047 B. It sat in that session's scratchpad. It is for development only and must not be
used for a deployment.

## Results (machine: i5-1235U, 12 threads, node v22.22.1, circom 2.2.3, snarkjs 0.7.6)

### Circuit size (`r1cs-counts.json`)

| Circuit | Constraints | Non-linear + linear | Wires |
|---|---|---|---|
| BN254, shipped | 19,879 | 13,159 + 6,720 | 19,898 |
| BLS12-381 port | 19,837 | 13,125 + 6,712 | 19,856 |
| Port, no commitment | 13,674 | 7,225 + 6,449 | 13,694 |

### Correctness (`witness-bench.json`)

- The honest witness passes `wtns.check`.
- 9 of 20 random users had a raw nullifier hash ≥ 2^254. All 9 were accepted.
- Every negative case was rejected:
  - tampered pseudonym;
  - tampered commitment;
  - `ms = 2^129`;
  - `ms + ℓ_J` (it opens the same commitment);
  - unmasked nullifier;
  - a pseudonym computed with BN254 Poseidon.

### Witness time (`witness-bench.json`, n = 20)

- `wtns.calculate`, matched constant coverage: BLS over BN is 0.95 at t = 2..5 and 1.01 at t = 2..17.
- Execution only: 0.99 and 1.00.

### Groth16 on BLS12-381

- Proofs verify, and a tampered nullifier is rejected (`witness-bench.json`, 3 runs).
- Prove time (`nocommit-bench.json`, n = 5):
  - port: 875.8 ± 18.9 ms;
  - no-commitment variant: 558.1 ± 11.4 ms;
  - ratio: 0.64.
- zkey size: 14,245,280 B for the port, 8,847,548 B for the no-commitment variant.

### Poseidon (`poseidon-params.json`, `reference-kat.json`, `mds-wide.json`, `reference-check.json`, `reference-emulate.json`)

- The generator reproduces circomlib's BN254 tables exactly for t = 2..17.
- **Reference test vectors.** All 16 outputs of `x5_254_3`, `x5_254_5`, `x5_255_3` and `x5_255_5`
  equal ours. The EIP-5988 copy is byte-identical to the reference file.
- **Reference constants.** The four instance files' round constants and MDS matrices equal ours:
  195 and 340 constants per field, and every matrix.
- **Reference generator at every width.** On BLS12-381 and on BN254, for t = 2..17:
  - the reference Grain stream gives our constants and MDS matrix;
  - the first matrix passes algorithms 1–3, and so does its transpose.
  The run took 55.2 s.
- **Round numbers.** `calc_round_numbers.py` and the 2023 `generate_params_poseidon.sage` both give
  R_F = 8, with R_P = 56 for t = 2..5 and R_P = 57 for t = 6..17, on both fields. Rounding up to a
  multiple of t (`generate_parameters_grain.sage:4`) gives circomlib's table exactly.
- **Shim self-test.** It finds known eigenvalues, and each failure path of algorithms 1–3 rejects
  its negative control.
- Every width from 2 to 17 also passes our Cauchy-structure and invariant-subspace checks.

### Field width (`field-width-tests.json`)

- circomlib's 254-bit `Num2Bits_strict` rejects 55.2% of the BLS12-381 field. That share includes every value ≥ 2^254.
- The 255-bit port accepts every canonical value and rejects every alias.
