pragma circom 2.0.0;

// Option A: Nf is public and the verifier looks it up in its ban list, so there is no tree in the
// circuit (and no 252-bit mask on Nf, which only the tree needed). Leg C stays, so the Jubjub
// commitment opening stays. lib.circom is halp-auth.circom without its main component.
include "lib.circom";

template HalpNoTree(msBitWidth) {
    signal input pseudonym;
    signal input nullifier;
    signal input commitmentX;
    signal input commitmentY;
    signal input challenge;
    signal input domainHash;
    signal input sessionNonce;
    signal input masterSecret;
    signal input blindingFactor;

    component p = Poseidon3();
    p.in[0] <== masterSecret;
    p.in[1] <== sessionNonce;
    p.in[2] <== domainHash;
    p.out === pseudonym;

    component n = Poseidon2();
    n.in[0] <== masterSecret;
    n.in[1] <== domainHash;
    n.out === nullifier;

    component c = JubjubPedersenCommitment(msBitWidth);
    c.ms <== masterSecret;
    c.r <== blindingFactor;
    c.Cx <== commitmentX;
    c.Cy <== commitmentY;

    signal challengeSquare;
    challengeSquare <== challenge * challenge;
    signal domainHashSquare;
    domainHashSquare <== domainHash * domainHash;
    signal sessionNonceSquare;
    sessionNonceSquare <== sessionNonce * sessionNonce;
}

component main {public [pseudonym, nullifier, commitmentX, commitmentY, challenge, domainHash, sessionNonce]} = HalpNoTree(129);
