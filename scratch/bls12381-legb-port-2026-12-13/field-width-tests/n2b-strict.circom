pragma circom 2.1.6;
// Num2Bits_strict on its own. Compiled twice with --prime bls12381: against circomlib 2.0.5
// (254-bit, unpatched) and against circomlib-bls12381 (255-bit port). See field-width-tests.mjs.
include "circomlib/circuits/bitify.circom";
component main = Num2Bits_strict();
