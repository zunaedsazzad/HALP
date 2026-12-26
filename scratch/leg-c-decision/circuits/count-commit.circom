pragma circom 2.1.6;
include "vendor/circomlib-bls12381/circuits/bitify.circom";
include "vendor/circomlib-bls12381/circuits/babyjub.circom";
include "vendor/circomlib-bls12381/circuits/escalarmulfix.circom";
template JubjubPedersenCommitment(msBitWidth) {
    signal input ms;          // master secret (private)
    signal input r;           // blinding factor (private)
    signal input Cx;          // expected commitment x-coordinate (public)
    signal input Cy;          // expected commitment y-coordinate (public)

    // Jubjub generators, both NUMS: GroupHash("G") and GroupHash("H") (see above).
    var BASE_G[2] = [
        47129452321676890884166195660743329439780233072997490236376334856986402939257,
        46239393566321487931055422701610930696119456803447433319924633562518545994245
    ];

    var BASE_H[2] = [
        48052028316928163968109215887614270754739935414577109764863589940357097897253,
        22351311275035544006326775039188608171252957369252987169831005288575734201532
    ];

    // Step 1: Compute ms·G_J
    //
    // msBitWidth MUST stay below log2(ell_J) ~= 251.86. G_J and H_J both have
    // order ell_J, so ms and ms + k*ell_J yield the IDENTICAL commitment while
    // Poseidon (which is not periodic mod ell_J) yields different pseudonyms and
    // nullifiers. (On Baby JubJub, at an earlier width of 253, 2^253 / ell ~= 5.3, so a malicious
    // holder could emit ~5 distinct nullifiers per domain from one credential and
    // satisfy every constraint in this file — defeating the ban/revocation property.)
    // At 129 bits no such alias exists, and this bound agrees with Leg C's ms < 2^128
    // (FieldOperations.MS_BITS) with one bit of headroom.
    component msBits = Num2Bits(msBitWidth);
    msBits.in <== ms;

    component mulG = EscalarMulFix(msBitWidth, BASE_G);
    for (var i = 0; i < msBitWidth; i++) {
        mulG.e[i] <== msBits.out[i];
    }

    // Step 2: Compute r·H_J
    // The blinding factor spans [0, ell_J) and ell_J < 2^252, so 252 bits cover it.
    component rBits = Num2Bits(252);
    rBits.in <== r;

    component mulH = EscalarMulFix(252, BASE_H);
    for (var i = 0; i < 252; i++) {
        mulH.e[i] <== rBits.out[i];
    }

    // Step 3: Add the two points: C = ms·G + r·H
    component adder = BabyAdd();
    adder.x1 <== mulG.out[0];
    adder.y1 <== mulG.out[1];
    adder.x2 <== mulH.out[0];
    adder.y2 <== mulH.out[1];

    // Step 4: Constrain result to match public commitment
    adder.xout === Cx;
    adder.yout === Cy;
}
component main {public [Cx, Cy]} = JubjubPedersenCommitment(129);
