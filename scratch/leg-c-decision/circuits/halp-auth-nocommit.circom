pragma circom 2.1.6;
// COUNTING ONLY: circuits/halp-auth.circom minus JubjubPedersenCommitment (C_bj, r, Num2Bits(129)).
include "vendor/circomlib-bls12381/circuits/poseidon.circom";
template T() {
    signal input pseudonym; signal input nullifier; signal input challenge;
    signal input domainHash; signal input sessionNonce; signal input masterSecret;
    component p = Poseidon(3); p.inputs[0] <== masterSecret; p.inputs[1] <== sessionNonce; p.inputs[2] <== domainHash; p.out === pseudonym;
    component n = Poseidon(2); n.inputs[0] <== masterSecret; n.inputs[1] <== domainHash; n.out === nullifier;
    signal a; a <== challenge * challenge; signal b; b <== domainHash * domainHash; signal c; c <== sessionNonce * sessionNonce;
}
component main {public [pseudonym, nullifier, challenge, domainHash, sessionNonce]} = T();
