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
/** BN254 scalar field order — the field Baby JubJub coordinates live in. */
export declare const P_BJ: bigint;
/** Baby JubJub prime-subgroup order ℓ (both G_BJ and H_BJ have this order). */
export declare const L_BJ: bigint;
/** Coordinates that MUST match halp-auth.circom BASE_G / BASE_H. */
export declare const G_BJ_COORDS: {
    x: bigint;
    y: bigint;
};
export declare const H_BJ_COORDS: {
    x: bigint;
    y: bigint;
};
export declare const Fp: Readonly<import("@noble/curves/abstract/modular.js").IField<bigint> & Required<Pick<import("@noble/curves/abstract/modular.js").IField<bigint>, "isOdd">>>;
/** The Baby JubJub point class (noble v2 `edwards()` returns the class directly). */
export declare const BJPoint: import("@noble/curves/abstract/edwards.js").EdwardsPointCons;
export type BJP = InstanceType<typeof BJPoint>;
/** Affine point as plain bigints — the shape the rest of the SDK passes around. */
export interface Pt {
    x: bigint;
    y: bigint;
}
export declare const ZERO: BJP;
export declare const G_BJ: BJP;
export declare const H_BJ: BJP;
/** Reduce into [0, ℓ). */
export declare const cL: (x: bigint) => bigint;
/**
 * Scalar multiplication tolerant of a zero scalar (noble throws on 0, and the
 * proof code legitimately hits 0 for a zero challenge).
 */
export declare function mul(P: BJP, s: bigint): BJP;
/** Pedersen commitment v·G_BJ + blind·H_BJ. */
export declare const commit: (v: bigint, blind: bigint) => BJP;
export declare const toPt: (P: BJP) => Pt;
export declare const fromPt: (p: Pt) => BJP;
export declare const eqPt: (a: Pt, b: Pt) => boolean;
/** 32-byte compressed encoding, byte-identical to `circomlibjs.packPoint`. */
export declare function pack(P: BJP): Uint8Array;
/** Inverse of `pack`. Throws if the bytes do not decode to a curve point. */
export declare function unpack(buf: Uint8Array): BJP;
