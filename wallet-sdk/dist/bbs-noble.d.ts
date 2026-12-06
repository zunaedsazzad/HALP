/**
 * bbs-noble.ts — Hand-rolled BBS+ over BLS12-381 (@noble/curves)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Why this exists
 * ---------------
 * HALP "Option 1" (see option1_hidden_ms_link_proof.md) binds a BBS+ credential
 * to a Groth16 SNARK via a cross-group equality proof on the master secret `ms`.
 * That binding needs two capabilities that `@mattrglobal/bbs-signatures` (sealed
 * WASM) does NOT expose:
 *   1. Blind issuance  — sign `message[0] = ms` without the issuer learning `ms`.
 *   2. A signature proof-of-knowledge that (a) accepts an EXTERNAL Fiat–Shamir
 *      challenge `c` and (b) RETURNS the hidden-`ms` response `s_ms = ρ_ms + c·ms`
 *      and its nonce `ρ_ms`, so the cross-group module can share `(c, ρ_ms, s_ms)`.
 * This module provides exactly those, on the BLS12-381 curve already in the stack.
 *
 * Scheme: classic BBS+ with signature (A, e, s) — the `h₀^s` blinding variant
 * (additive notation here; points are additive in @noble/curves). The `s` term is
 * required because blind issuance splits it as s = s' + s''.
 *
 *   B = g1 + s·h0 + Σ_{i=1..L} m_i·h_i        A = (1/(x+e))·B
 *   verify:  e(A, w + e·g2) = e(B, g2),  where w = x·g2 (public key)
 *
 * Index convention (keep consistent everywhere):
 *   code message index j (0-based) ↔ math m_{j+1} ↔ generator h_{j+1}
 *   h0 is the signature-blinding generator. ms lives at code index 0 (→ h_1).
 */
/** BLS12-381 scalar field order (r_BLS). */
export declare const ORDER: bigint;
declare const G1: import("@noble/curves/abstract/weierstrass").WeierstrassPointCons<bigint>;
declare const G2: import("@noble/curves/abstract/weierstrass").WeierstrassPointCons<import("@noble/curves/abstract/tower").Fp2>;
type G1Point = InstanceType<typeof G1>;
type G2Point = InstanceType<typeof G2>;
/** Uniform-ish scalar in [0, ORDER): wide (48-byte) reduction to avoid 32-byte bias. */
export declare function randScalar(): bigint;
/** Scalar·G1 that tolerates a zero scalar (noble's multiply throws on 0). */
declare function mulG1(P: G1Point, s: bigint): G1Point;
declare function mulG2(P: G2Point, s: bigint): G2Point;
/**
 * Returns [h0, h1, …, hn] derived deterministically via hash-to-curve.
 * Both signer and verifier call this with the same n → identical generators,
 * so no shared parameter file is needed.
 */
export declare function getGenerators(n: number): G1Point[];
/**
 * Map message bytes → scalar (deterministic). Prototype mapping:
 * sha256(domainSep ‖ msg) reduced mod ORDER. Signer & verifier agree byte-for-byte.
 */
export declare function messageToScalar(msg: Uint8Array): bigint;
export declare function messagesToScalars(msgs: Uint8Array[]): bigint[];
export interface KeyPair {
    sk: bigint;
    pk: G2Point;
}
export interface Signature {
    A: G1Point;
    e: bigint;
    s: bigint;
}
/** Σ-protocol PoK of (sPrime, ms) opening C = sPrime·h0 + ms·h1. */
export interface CommitPoK {
    T: G1Point;
    z0: bigint;
    z1: bigint;
}
export interface BlindCommit {
    C: G1Point;
    sPrime: bigint;
    pok: CommitPoK;
}
export interface PartialSignature {
    A: G1Point;
    e: bigint;
    sPP: bigint;
}
/** BBS+ signature proof-of-knowledge with hidden messages. Challenge `c` external. */
export interface HiddenProof {
    Aprime: G1Point;
    Abar: G1Point;
    d: G1Point;
    C1: G1Point;
    C2: G1Point;
    eHat: bigint;
    r2Hat: bigint;
    r3Hat: bigint;
    sHat: bigint;
    mHat: Record<number, bigint>;
    revealedIdx: number[];
    L: number;
}
export declare function keyGen(): KeyPair;
export declare function sign(sk: bigint, scalars: bigint[]): Signature;
export declare function verify(pk: G2Point, sig: Signature, scalars: bigint[]): boolean;
/**
 * Holder step 1+2: C = sPrime·h0 + ms·h1, with a Schnorr PoK of (sPrime, ms).
 * The issuer never learns `ms` (C is perfectly hiding via sPrime).
 */
export declare function blindCommit(ms: bigint): BlindCommit;
/** Issuer-side check that the holder knows (sPrime, ms) opening C. */
export declare function verifyBlindCommit(C: G1Point, pok: CommitPoK): boolean;
/**
 * Issuer step 3: blind-sign. Folds in g1, the issuer's own messages, and the
 * issuer blinding s'', WITHOUT learning ms.
 *   B = C + g1 + sPP·h0 + Σ_{i≥2} issuerScalars·h_i
 *   A = (1/(x+e))·B
 * `issuerScalars` are messages m_2…m_L (code indices 1…L-1); ms is m_1 (index 0).
 */
export declare function blindSign(sk: bigint, C: G1Point, pok: CommitPoK, issuerScalars: bigint[]): PartialSignature;
/**
 * Holder step 4: unblind. s = sPrime + s''; reconstruct σ = (A, e, s) over the
 * FULL message vector [ms, ...issuerScalars] and verify it is a valid signature.
 */
export declare function unblind(pk: G2Point, partial: PartialSignature, sPrime: bigint, allScalars: bigint[]): Signature;
interface ProveState {
    Aprime: G1Point;
    Abar: G1Point;
    d: G1Point;
    C1: G1Point;
    C2: G1Point;
    e: bigint;
    r2: bigint;
    r3: bigint;
    sP: bigint;
    scalars: bigint[];
    hidden: number[];
    revealedIdx: number[];
    eT: bigint;
    r2T: bigint;
    r3T: bigint;
    sT: bigint;
    mT: Record<number, bigint>;
}
/** Phase 1: produce first-round commitments (must be hashed into `c`). */
export declare function proveHiddenCommit(sig: Signature, scalars: bigint[], revealedIdx: number[]): {
    commitments: G1Point[];
    state: ProveState;
    rhoMs: bigint;
};
/** Phase 2: with external challenge `c`, produce responses + exposed (ρ_ms, sMs). */
export declare function proveHiddenFinish(state: ProveState, c: bigint): {
    proof: HiddenProof;
    sMs: bigint;
    rhoMs: bigint;
};
/** Convenience single-shot: caller supplies the external challenge `c`. */
export declare function proveHidden(sig: Signature, scalars: bigint[], revealedIdx: number[], c: bigint): {
    proof: HiddenProof;
    sMs: bigint;
    rhoMs: bigint;
};
/**
 * Verify a HiddenProof against external challenge `c` and the revealed scalars
 * (map: code-index → scalar). Returns the exposed `sMs` on success so a caller
 * can cross-check the cross-group binding.
 */
export declare function verifyHidden(pk: G2Point, proof: HiddenProof, revealedScalars: Record<number, bigint>, c: bigint): {
    ok: boolean;
    sMs?: bigint;
};
export declare const ser: {
    g1ToHex: (p: G1Point) => string;
    g1FromHex: (h: string) => G1Point;
    g2ToHex: (p: G2Point) => string;
    g2FromHex: (h: string) => G2Point;
    scalarToHex: (x: bigint) => string;
    scalarFromHex: (h: string) => bigint;
};
export declare const curve: {
    bls: import("@noble/curves/abstract/bls").BlsCurvePairWithSignatures;
    G1: import("@noble/curves/abstract/weierstrass").WeierstrassPointCons<bigint>;
    G2: import("@noble/curves/abstract/weierstrass").WeierstrassPointCons<import("@noble/curves/abstract/tower").Fp2>;
    g1: import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>;
    g2: import("@noble/curves/abstract/weierstrass").WeierstrassPoint<import("@noble/curves/abstract/tower").Fp2>;
    Fr: import("@noble/curves/abstract/modular").IField<bigint>;
    Fp12: import("@noble/curves/abstract/tower").Fp12Bls;
    mulG1: typeof mulG1;
    mulG2: typeof mulG2;
    fAdd: (a: bigint, b: bigint) => bigint;
    fMul: (a: bigint, b: bigint) => bigint;
    fSub: (a: bigint, b: bigint) => bigint;
    fNeg: (a: bigint) => bigint;
    fInv: (a: bigint) => bigint;
    fc: (x: bigint) => bigint;
};
export {};
