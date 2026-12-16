# Leg B timing: BN254 vs BLS12-381 (2026-12-13)

This is a timing-only comparison of HALP's Groth16 leg on BN254 and on BLS12-381. It uses the same
`circuits/halp-auth.circom` and a real HALP witness. The BLS12-381 run reuses that witness with the
prime swapped, so its proof does not verify by design. The prover and verifier still do the same work
as for a real proof. The BLS12-381 setup is a throwaway single-party ptau (power 15) plus zkey_0.

Results: `results.json` and `bench-curves.log` (i5-1235U, node 22.22.1, snarkjs 0.7.6, 5 runs each).

| | BN254 | BLS12-381 |
|---|---|---|
| Constraints / wires (circom 2.2.3) | 19,879 / 19,898 | 19,879 / 19,898 |
| Groth16 prove, mean (sd) | 588.7 ms (22.1) | 929.6 ms (63.7) → ×1.58 |
| Groth16 verify, mean (sd) | 9.4 ms (1.7) | 9.8 ms (1.0) |
| proof + publicSignals JSON | 1,384 B | 1,693 B |
| zkey | 10,038,181 B | 14,270,324 B |

Rerun:

    cd circuits && circom halp-auth.circom --r1cs --prime bls12381 -o <dir> -l node_modules
    OUT_DIR=<dir>/ node scratch/bls12381-legb-timing-2026-12-13/bench-curves.mjs

The script builds the setup in OUT_DIR the first time, which takes about 5 minutes (prepare phase2 is
most of it).
