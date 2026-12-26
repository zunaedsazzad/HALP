pragma circom 2.1.6;
include "vendor/circomlib-bls12381/circuits/bitify.circom";
template R() { signal input ms; component b = Num2Bits(129); b.in <== ms; }
component main = R();
