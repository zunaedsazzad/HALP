pragma circom 2.1.6;
// Bits2Num_strict (255-bit port): the bits are private inputs, so a prover can try an alias x + q.
include "circomlib/circuits/bitify.circom";
component main = Bits2Num_strict();
