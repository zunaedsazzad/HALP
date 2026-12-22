# Smaller circuits: how fast would HALP prove?

Medians of 15 runs, 12th Gen Intel(R) Core(TM) i5-1235U, Node v22.22.1. Script: run.mjs.

## The SNARK alone

| Circuit | Constraints | Witness, 1 core | Groth16 prove, 1 core | Groth16 prove, all cores | Verify |
|---|---|---|---|---|---|
| current | 19,837 | 67.6 ms | 4.21 s | 872 ms | 11.3 ms |
| no-tree | 7,288 | 78.7 ms | 1.58 s | 331 ms | 13.0 ms |
| hashes-only | 1,125 | 38.8 ms | 430 ms | 93.7 ms | 10.9 ms |

## A whole login

| Design | Prove, 1 core | Prove, all cores | Verify, 1 core | Bytes (binary) |
|---|---|---|---|---|
| today | 4.70 s | 1.08 s | 111 ms | 2,672 |
| option A (no tree) | 1.79 s | 499 ms | 112 ms | 2,640 |
| option A + commit-and-prove* | 574 ms | 225 ms | 85.9 ms | 1,136 |

\* Not implemented: the sum of Leg A (83.2 ms), the commitment link (11.5 ms), and the small circuit's witness, Groth16 proof and self-check, all measured here. A real LegoGroth16 is a different
library (Rust), so its own speed will differ.

"today" is the end-to-end measurement of the earlier bench-nym run. Summed from parts like the other two rows it is 4.40 s on one core.

## Against CFRG pseudonyms (faster MSM variant, one core): from which N is HALP cheaper?

| Design | Prove | Verify | Bytes |
|---|---|---|---|
| today | never up to 1000 | N ≳ 187 | N ≳ 63 |
| option A (no tree) | never up to 1000 | N ≳ 193 | N ≳ 63 |
| option A + commit-and-prove* | never up to 1000 | N ≳ 101 | N ≳ 14 |
