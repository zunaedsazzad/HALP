pragma circom 2.0.0;

// Option A + commit-and-prove: only the two hashes are left in the circuit. A commit-and-prove SNARK
// (e.g. LegoGroth16) would commit to masterSecret outside these constraints and link that commitment
// to the BBS proof, replacing Leg C and the Jubjub opening. This file is plain Groth16: it measures
// the circuit cost, not a commit-and-prove system.
include "lib.circom";

template HalpHashes() {
    signal input pseudonym;
    signal input nullifier;
    signal input challenge;
    signal input domainHash;
    signal input sessionNonce;
    signal input masterSecret;

    component p = Poseidon3();
    p.in[0] <== masterSecret;
    p.in[1] <== sessionNonce;
    p.in[2] <== domainHash;
    p.out === pseudonym;

    component n = Poseidon2();
    n.in[0] <== masterSecret;
    n.in[1] <== domainHash;
    n.out === nullifier;

    signal challengeSquare;
    challengeSquare <== challenge * challenge;
    signal domainHashSquare;
    domainHashSquare <== domainHash * domainHash;
    signal sessionNonceSquare;
    sessionNonceSquare <== sessionNonce * sessionNonce;
}

component main {public [pseudonym, nullifier, challenge, domainHash, sessionNonce]} = HalpHashes();
