pragma circom 2.1.6;

// PROTOTYPE (scratch/leg-c-checks; copied from scratch/leg-c-decision), not the real circuit. Option A1: Leg C removed.
// masterSecret is a PUBLIC input; the verifier never sees it: it receives only
// D = ms*IC_ms + v*delta_1 (a Pedersen commitment in G1) and C' = C - v*G1 (Crescent's
// "committed public input" method). No Jubjub commitment, no blinding factor, no range check:
// ms, the BBS+ message and the circuit all live in the same field q.
// Same Poseidon instances as circuits/halp-auth.circom (vendored BLS12-381 circomlib).
include "vendor/circomlib-bls12381/circuits/poseidon.circom";

template HalpAuthA1() {
    signal input pseudonym;
    signal input nullifier;
    signal input challenge;
    signal input domainHash;
    signal input sessionNonce;
    signal input masterSecret;      // public input, hidden behind D on the wire

    component p = Poseidon(3);
    p.inputs[0] <== masterSecret;
    p.inputs[1] <== sessionNonce;
    p.inputs[2] <== domainHash;
    p.out === pseudonym;

    component n = Poseidon(2);
    n.inputs[0] <== masterSecret;
    n.inputs[1] <== domainHash;
    n.out === nullifier;

    // Same dummy squares as the real circuit (they add one constraint each).
    signal challengeSquare;    challengeSquare <== challenge * challenge;
    signal domainHashSquare;   domainHashSquare <== domainHash * domainHash;
    signal sessionNonceSquare; sessionNonceSquare <== sessionNonce * sessionNonce;
}

// masterSecret is the LAST public input, so IC_ms = IC[6] in verification_key.json.
component main {public [pseudonym, nullifier, challenge, domainHash, sessionNonce, masterSecret]} = HalpAuthA1();
