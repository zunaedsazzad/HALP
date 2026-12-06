"use strict";
/**
 * babyjub-noble.ts — Baby JubJub over @noble/curves (drop-in for circomlibjs)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists
 * ---------------
 * `circomlibjs.mulPointEscalar` costs ~7.2 ms per scalar multiplication on the
 * reference machine — it is a naive double-and-add over ffjavascript's Montgomery
 * field, with a bigint↔F-element conversion on every operation. Leg C performs
 * thousands of them, and they are the single dominant term in the measured
 * 13.7 s cross-group proof.
 *
 * The same curve under @noble/curves' generic twisted-Edwards implementation
 * costs ~0.29 ms fixed-base (wNAF-cached) and ~2.5 ms for an arbitrary point:
 * a 25x / 2.8x improvement for identical output. `assertMatchesCircomlibjs()`
 * (see test/babyjub-noble.test.ts) checks the two agree bit-for-bit.
 *
 * Curve (twisted Edwards over the BN254 scalar field):
 *   a·x² + y² = 1 + d·x²·y²      a = 168700, d = 168696
 *   |E| = 8·ℓ,  ℓ = 2736030358979909402780800718157159386076813972158567259200215660948447373041
 *
 * Interop notes
 * -------------
 * - `G_BJ` / `H_BJ` MUST equal `BASE_G` / `BASE_H` in circuits/halp-auth.circom,
 *   or the Groth16 leg opens a different commitment than Leg C proves. Asserted
 *   at module load.
 * - Point compression uses the *circomlib* convention (little-endian y, with
 *   "x > p/2" in the top bit), not noble's. noble's own `toBytes`/`fromBytes`
 *   do not round-trip for a custom `Fp` of this width, and circomlib's encoding
 *   is what the rest of the ecosystem reads. `pack`/`unpack` below match
 *   `circomlibjs.packPoint`/`unpackPoint` exactly.
 *
 * ⚠️  H_BJ provenance: the coordinates below are NOT a hash-to-curve output,
 * despite what earlier comments in this repo (and halp-auth.circom) claimed.
 * They are the second generator from circomlib's own test vectors
 * (circomlib/test/babyjub.js:51). The point is on the curve and in the prime-order
 * subgroup, and its discrete log w.r.t. G_BJ is not a small multiple, so Pedersen
 * binding is not obviously broken — but this is a copied constant, not a
 * reproducible nothing-up-my-sleeve derivation. Do not describe it as one.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.eqPt = exports.fromPt = exports.toPt = exports.commit = exports.cL = exports.H_BJ = exports.G_BJ = exports.ZERO = exports.BJPoint = exports.Fp = exports.H_BJ_COORDS = exports.G_BJ_COORDS = exports.L_BJ = exports.P_BJ = void 0;
exports.mul = mul;
exports.pack = pack;
exports.unpack = unpack;
const edwards_js_1 = require("@noble/curves/abstract/edwards.js");
const modular_js_1 = require("@noble/curves/abstract/modular.js");
/** BN254 scalar field order — the field Baby JubJub coordinates live in. */
exports.P_BJ = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');
/** Baby JubJub prime-subgroup order ℓ (both G_BJ and H_BJ have this order). */
exports.L_BJ = BigInt('2736030358979909402780800718157159386076813972158567259200215660948447373041');
const A_BJ = 168700n;
const D_BJ = 168696n;
/** Coordinates that MUST match halp-auth.circom BASE_G / BASE_H. */
exports.G_BJ_COORDS = {
    x: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
    y: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
};
exports.H_BJ_COORDS = {
    x: 17777552123799933955779906779655732241715742912184938656739573121738514868268n,
    y: 2626589144620713026669568689430873010625803728049924121243784502389097019475n,
};
exports.Fp = (0, modular_js_1.Field)(exports.P_BJ);
/** The Baby JubJub point class (noble v2 `edwards()` returns the class directly). */
exports.BJPoint = (0, edwards_js_1.edwards)({
    p: exports.P_BJ,
    n: exports.L_BJ,
    h: 8n,
    a: A_BJ,
    d: D_BJ,
    Gx: exports.G_BJ_COORDS.x,
    Gy: exports.G_BJ_COORDS.y,
}, { Fp: exports.Fp });
exports.ZERO = exports.BJPoint.ZERO;
exports.G_BJ = exports.BJPoint.BASE;
exports.H_BJ = exports.BJPoint.fromAffine(exports.H_BJ_COORDS);
// Fixed-base wNAF tables. Every scalar multiplication in the bounded cross-group
// proof is against one of these two generators, so this is where the win lands.
exports.G_BJ.precompute(8);
exports.H_BJ.precompute(8);
// ── Load-time invariants ──────────────────────────────────────────────────────
// A silent mismatch here means Leg C proves a commitment the SNARK never opens,
// which surfaces much later as an unexplained verification failure.
(function selfCheck() {
    if (exports.G_BJ.toAffine().x !== exports.G_BJ_COORDS.x || exports.G_BJ.toAffine().y !== exports.G_BJ_COORDS.y) {
        throw new Error('babyjub-noble: G_BJ does not match halp-auth.circom BASE_G');
    }
    exports.H_BJ.assertValidity();
    // Prime-order check: H·(ℓ−1) == −H  ⟺  H·ℓ == O. (noble rejects the scalar ℓ itself.)
    if (!exports.H_BJ.multiply(exports.L_BJ - 1n).equals(exports.H_BJ.negate())) {
        throw new Error('babyjub-noble: H_BJ is not in the order-ℓ subgroup');
    }
    if (exports.G_BJ.multiply(exports.L_BJ - 1n).equals(exports.G_BJ) || !exports.G_BJ.multiply(exports.L_BJ - 1n).equals(exports.G_BJ.negate())) {
        throw new Error('babyjub-noble: G_BJ is not in the order-ℓ subgroup');
    }
})();
// ── Scalar helpers ────────────────────────────────────────────────────────────
/** Reduce into [0, ℓ). */
const cL = (x) => ((x % exports.L_BJ) + exports.L_BJ) % exports.L_BJ;
exports.cL = cL;
/**
 * Scalar multiplication tolerant of a zero scalar (noble throws on 0, and the
 * proof code legitimately hits 0 for a zero challenge).
 */
function mul(P, s) {
    const k = (0, exports.cL)(s);
    return k === 0n ? exports.ZERO : P.multiply(k);
}
/** Pedersen commitment v·G_BJ + blind·H_BJ. */
const commit = (v, blind) => mul(exports.G_BJ, v).add(mul(exports.H_BJ, blind));
exports.commit = commit;
// ── Plain-bigint interop ──────────────────────────────────────────────────────
const toPt = (P) => {
    const a = P.toAffine();
    return { x: a.x, y: a.y };
};
exports.toPt = toPt;
const fromPt = (p) => (p.x === 0n && p.y === 1n ? exports.ZERO : exports.BJPoint.fromAffine(p));
exports.fromPt = fromPt;
const eqPt = (a, b) => a.x === b.x && a.y === b.y;
exports.eqPt = eqPt;
// ── Compression (circomlib convention: LE y, sign bit = "x > p/2") ────────────
const P_HALF = exports.P_BJ >> 1n;
/** 32-byte compressed encoding, byte-identical to `circomlibjs.packPoint`. */
function pack(P) {
    const { x, y } = P.toAffine();
    const out = new Uint8Array(32);
    let v = y;
    for (let i = 0; i < 32; i++) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
    }
    if (x > P_HALF)
        out[31] |= 0x80;
    return out;
}
/** Inverse of `pack`. Throws if the bytes do not decode to a curve point. */
function unpack(buf) {
    if (buf.length !== 32)
        throw new Error(`babyjub-noble.unpack: expected 32 bytes, got ${buf.length}`);
    const signed = (buf[31] & 0x80) !== 0;
    let y = 0n;
    for (let i = 31; i >= 0; i--) {
        const b = i === 31 ? buf[i] & 0x7f : buf[i];
        y = (y << 8n) | BigInt(b);
    }
    if (y >= exports.P_BJ)
        throw new Error('babyjub-noble.unpack: y out of field');
    // The identity (0,1) is a valid encoding, but noble's assertValidity rejects ZERO
    // outright. Accept it here (circomlibjs.unpackPoint does too) and let protocol-level
    // checks decide whether an identity element is acceptable in a given position.
    if (y === 1n && !signed)
        return exports.ZERO;
    // a·x² + y² = 1 + d·x²y²  ⟹  x² = (1 − y²) / (a − d·y²)
    const y2 = exports.Fp.sqr(y);
    const num = exports.Fp.sub(1n, y2);
    const den = exports.Fp.sub(A_BJ, exports.Fp.mul(D_BJ, y2));
    if (exports.Fp.is0(den))
        throw new Error('babyjub-noble.unpack: not a curve point');
    let x = exports.Fp.sqrt(exports.Fp.div(num, den)); // throws if non-residue
    if (signed !== x > P_HALF)
        x = exports.Fp.neg(x);
    const P = exports.BJPoint.fromAffine({ x, y });
    P.assertValidity();
    return P;
}
