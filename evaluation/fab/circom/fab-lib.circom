pragma circom 2.1.6;

// FAB's two relations (Soler et al. 2026, Fig. 11) on HALP's stack: circom over the BLS12-381 scalar field, snarkjs.
// They prove what the corrected Rust circuits prove (../patches/02-corrected.patch). Where there was a choice, the
// cheaper form was taken, so that FAB gets its best case.
include "../../../circuits/vendor/circomlib-bls12381/circuits/bitify.circom";
include "../../../circuits/vendor/circomlib-bls12381/circuits/babyjub.circom";
include "../../../circuits/vendor/circomlib-bls12381/circuits/montgomery.circom";
include "../../../circuits/vendor/circomlib-bls12381/circuits/escalarmulfix.circom";
include "build/fab-constants.circom";      // FAB_ARK(), FAB_MDS(), FAB_G(): exported from the Rust code by build.mjs

// One permutation of FAB's Poseidon: arkworks sponge, t = 3, 8 full and 31 partial rounds, x^5.
// Linear layers are kept inside the S-box inputs, so only the 55 S-boxes cost constraints.
template FabPermutation() {
    signal input in[3];
    signal output out[3];
    var ARK[39][3] = FAB_ARK();
    var M[3][3] = FAB_MDS();
    signal x[39][3];
    signal x2[39][3];
    signal x4[39][3];
    signal y[39][3];
    var s[3] = [in[0], in[1], in[2]];
    for (var r = 0; r < 39; r++) {
        for (var i = 0; i < 3; i++) {
            if (r < 4 || r >= 35 || i == 0) {
                x[r][i] <== s[i] + ARK[r][i];
                x2[r][i] <== x[r][i] * x[r][i];
                x4[r][i] <== x2[r][i] * x2[r][i];
                y[r][i] <== x4[r][i] * x[r][i];
            } else {
                x[r][i] <== 0; x2[r][i] <== 0; x4[r][i] <== 0;
                y[r][i] <== s[i] + ARK[r][i];
            }
        }
        for (var i = 0; i < 3; i++) s[i] = M[i][0]*y[r][0] + M[i][1]*y[r][1] + M[i][2]*y[r][2];
    }
    for (var i = 0; i < 3; i++) out[i] <== s[i];
}

// CRHGadget::evaluate: the inputs are absorbed two at a time into state[1..2]; the digest is state[1].
template FabHash(n) {
    signal input in[n];
    signal output out;
    var blocks = (n + 1) \ 2;
    component p[blocks];
    for (var b = 0; b < blocks; b++) {
        p[b] = FabPermutation();
        p[b].in[0] <== b == 0 ? 0 : p[b-1].out[0];
        p[b].in[1] <== (b == 0 ? 0 : p[b-1].out[1]) + in[2*b];
        p[b].in[2] <== (b == 0 ? 0 : p[b-1].out[2]) + (2*b + 1 < n ? in[2*b + 1] : 0);
    }
    out <== p[blocks-1].out[1];
}

// ── variable-base multiplication: circomlib 2.0.5 escalarmulany.circom (GPL-3.0) without its zero-point case ──
// p must be a point of the prime-order subgroup other than 0; here it is the issuer key, which the realm knows.
template Pick2() {
    signal input sel;
    signal input in[2][2];
    signal output out[2];
    out[0] <== (in[1][0] - in[0][0])*sel + in[0][0];
    out[1] <== (in[1][1] - in[0][1])*sel + in[0][1];
}
template BitElementMul() {
    signal input sel;
    signal input dblIn[2];
    signal input addIn[2];
    signal output dblOut[2];
    signal output addOut[2];
    component doubler = MontgomeryDouble();
    component adder = MontgomeryAdd();
    component selector = Pick2();
    selector.sel <== sel;
    doubler.in <== dblIn;
    adder.in1 <== doubler.out;
    adder.in2 <== addIn;
    selector.in[0] <== addIn;
    selector.in[1] <== adder.out;
    dblOut <== doubler.out;
    addOut <== selector.out;
}
template SegmentMul(n) {
    signal input e[n];
    signal input p[2];
    signal output out[2];
    signal output dbl[2];
    component bits[n-1];
    component e2m = Edwards2Montgomery();
    e2m.in <== p;
    for (var i = 0; i < n-1; i++) {
        bits[i] = BitElementMul();
        if (i == 0) { bits[i].dblIn <== e2m.out; bits[i].addIn <== e2m.out; }
        else { bits[i].dblIn <== bits[i-1].dblOut; bits[i].addIn <== bits[i-1].addOut; }
        bits[i].sel <== e[i+1];
    }
    dbl <== bits[n-2].dblOut;
    component m2e = Montgomery2Edwards();
    m2e.in <== bits[n-2].addOut;
    component minus = BabyAdd();
    minus.x1 <== m2e.out[0]; minus.y1 <== m2e.out[1];
    minus.x2 <== -p[0]; minus.y2 <== p[1];
    component last = Pick2();
    last.sel <== e[0];
    last.in[0][0] <== minus.xout; last.in[0][1] <== minus.yout;
    last.in[1] <== m2e.out;
    out <== last.out;
}
template MulAny(n) {
    signal input e[n];
    signal input p[2];
    signal output out[2];
    component lo = SegmentMul(148);
    component hi = SegmentMul(n - 148);
    for (var i = 0; i < n; i++) {
        if (i < 148) { lo.e[i] <== e[i]; } else { hi.e[i-148] <== e[i]; }
    }
    lo.p <== p;
    component dbl = MontgomeryDouble();
    component m2e = Montgomery2Edwards();
    dbl.in <== lo.dbl;
    m2e.in <== dbl.out;
    hi.p <== m2e.out;
    component add = BabyAdd();
    add.x1 <== lo.out[0]; add.y1 <== lo.out[1];
    add.x2 <== hi.out[0]; add.y2 <== hi.out[1];
    out[0] <== add.xout; out[1] <== add.yout;
}

// The 255 inputs are bits and their value is below q. As in Zcash's to_bits_le_strict: walk down the bits of q - 1;
// where q - 1 has a 0, the bit may be 1 only if some earlier bit was already smaller. 388 constraints with the
// booleans (circomlib's Num2Bits_strict: 521); it brings FabAuth under 2^12, which halves its FFTs.
template CanonicalBits() {
    signal input in[255];
    signal equal[256];          // 1 while all bits so far, where q - 1 has a 1, are 1
    equal[255] <== 1;
    for (var i = 254; i >= 0; i--) {
        if (((-1 >> i) & 1) == 1) {
            in[i] * (in[i] - 1) === 0;
            equal[i] <== equal[i+1] * in[i];
        } else {
            (1 - equal[i+1] - in[i]) * in[i] === 0;
            equal[i] <== equal[i+1];
        }
    }
}

// R^auth: a Schnorr signature of the identity provider on H(x), and pseudonym = H(x, seed).
template FabAuth() {
    signal input pseudonym;
    signal input seed;
    signal input issuer[2];
    signal input x;
    signal input e;          // challenge: the low 251 bits of H(R, H(x))
    signal input s;

    component id = FabHash(2);
    id.in[0] <== x; id.in[1] <== seed;
    id.out === pseudonym;
    component hx = FabHash(1);
    hx.in[0] <== x;

    component sBits = Num2Bits(252);
    sBits.in <== s;
    component sG = EscalarMulFix(252, FAB_G());
    sG.e <== sBits.out;

    // The 251 challenge bits are the low bits of the canonical decomposition of the hash, so one decomposition
    // serves for both (the Rust circuit makes two).
    signal eBits[255];
    component ePk = MulAny(251);
    ePk.p <== issuer;
    for (var i = 0; i < 251; i++) {
        eBits[i] <-- (e >> i) & 1;
        ePk.e[i] <== eBits[i];
    }
    component R = BabyAdd();
    R.x1 <== sG.out[0]; R.y1 <== sG.out[1];
    R.x2 <== ePk.out[0]; R.y2 <== ePk.out[1];
    component h = FabHash(3);
    h.in[0] <== R.xout; h.in[1] <== R.yout; h.in[2] <== hx.out;
    component canonical = CanonicalBits();
    var sum = 0;
    for (var i = 0; i < 255; i++) {
        if (i >= 251) { eBits[i] <-- (h.out >> i) & 1; }
        canonical.in[i] <== eBits[i];
        sum += eBits[i] * 2**i;
    }
    sum === h.out;
}

template Lsb() {
    signal input in;
    signal output out;
    signal bits[255];
    component canonical = CanonicalBits();
    var sum = 0;
    for (var i = 0; i < 255; i++) {
        bits[i] <-- (in >> i) & 1;
        canonical.in[i] <== bits[i];
        sum += bits[i] * 2**i;
    }
    sum === in;
    out <== bits[0];
}
// a >= b as integers in [0, q), given their lowest bits (FAB's method, with the bits enforced)
template EnforceGe() {
    signal input a;
    signal input aOdd;
    signal input b;
    signal input bOdd;
    component d = Lsb();
    d.in <== a - b;
    aOdd + bOdd - 2*aOdd*bOdd === d.out;
}

// R^block: the same x has pseudonym H(x, seed) at the target realm, and H(x, seed2) lies in an interval
// [lower, upper) that is a leaf of the trusted realm's tree.
template FabBlock(depth) {
    signal input pseudonym;
    signal input seed;
    signal input seed2;
    signal input root;
    signal input x;
    signal input lower;
    signal input upper;
    signal input path[depth];
    signal input index[depth];      // bits, lowest first

    component id = FabHash(2);
    id.in[0] <== x; id.in[1] <== seed;
    id.out === pseudonym;
    component id2 = FabHash(2);
    id2.in[0] <== x; id2.in[1] <== seed2;

    component leaf = FabHash(2);
    leaf.in[0] <== lower; leaf.in[1] <== upper;
    component node[depth];
    signal left[depth];
    for (var i = 0; i < depth; i++) {
        var below = i == 0 ? leaf.out : node[i-1].out;
        index[i] * (index[i] - 1) === 0;
        left[i] <== below + index[i] * (path[i] - below);
        node[i] = FabHash(2);
        node[i].in[0] <== left[i];
        node[i].in[1] <== path[i] + below - left[i];
    }
    node[depth-1].out === root;

    component odd = Lsb();   odd.in <== id2.out;
    component oddL = Lsb();  oddL.in <== lower;
    component oddU = Lsb();  oddU.in <== upper - 1;
    component above = EnforceGe();
    above.a <== id2.out; above.aOdd <== odd.out; above.b <== lower; above.bOdd <== oddL.out;
    component under = EnforceGe();
    under.a <== upper - 1; under.aOdd <== oddU.out; under.b <== id2.out; under.bOdd <== odd.out;
}
