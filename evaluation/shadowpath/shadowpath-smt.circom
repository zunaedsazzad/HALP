pragma circom 2.1.6;
/**
 * ShadowPath's sparse-Merkle status relation (Herbke et al., arXiv 2608.19937v2) on HALP's stack:
 * BLS12-381, HALP's Poseidon, snarkjs. A port of the relation in the authors' artifact, file
 * go-verkle-zk/cmd/smt_baseline/main.go (BW6-761, gnark, 15,303 constraints), read on 2026-12-29.
 * Same hashes in the same order, same tags (101..107), same Poseidon width (t = 4, 8 + 56 rounds), depth 50.
 * It does not check the credential: neither does theirs.
 */
include "../../circuits/vendor/circomlib-bls12381/circuits/poseidon.circom";
include "../../circuits/vendor/circomlib-bls12381/circuits/bitify.circom";

template Tagged(tag) {
    signal input a, b;
    signal output out;
    component h = Poseidon(3);
    h.inputs[0] <== tag;
    h.inputs[1] <== a;
    h.inputs[2] <== b;
    out <== h.out;
}

template ShadowPathSmt(depth, issuer) {
    signal input root, epoch, challenge, r, beta;                 // public x = (R_e, e, c, r, beta)
    signal input ls, nonce, leaf, siblings[depth];                // private

    signal u <== Tagged(101)(ls, issuer);
    signal vcid <== Tagged(102)(u, nonce);
    signal ctx <== Tagged(104)(challenge, epoch);
    signal base <== Tagged(105)(vcid, ctx);
    signal bind <== Tagged(106)(base, r);
    bind === beta;

    signal h <== Tagged(103)(vcid, 0);
    signal bits[255] <== Num2Bits_strict()(h);                    // canonical: h + q refused
    var fp = 0;
    for (var i = 0; i < 128; i++) fp += bits[i] * 2**i;
    signal fpInv <-- fp != 0 ? 1 / fp : 0;
    fp * fpInv === 1;                                             // fp != 0
    signal diffInv <-- leaf != fp ? 1 / (leaf - fp) : 0;
    (leaf - fp) * diffInv === 1;                                  // not revoked: empty or another fingerprint

    signal cur[depth + 1], left[depth];
    cur[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        left[i] <== cur[i] + bits[128 + i] * (siblings[i] - cur[i]);
        cur[i + 1] <== Tagged(107)(left[i], cur[i] + siblings[i] - left[i]);
    }
    cur[depth] === root;
}
component main {public [root, epoch, challenge, r, beta]} = ShadowPathSmt(50, 1);
