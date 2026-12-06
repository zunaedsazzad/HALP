/**
 * crossgroup-eq-bits.ts — Leg C: cross-group equality proof (HALP Option 1)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * ⚠️  SUPERSEDED for production use by crossgroup-bounded.ts, which proves the same
 * statement with one range-checked sigma protocol instead of 250 per-bit OR-proofs.
 * This file is retained as the measured baseline for the evaluation — the bit
 * decomposition is what the general construction costs when `ms` is not bounded, and
 * that measurement is the point.
 *
 * ⚠️  THE PROTOCOL IN THIS FILE IS FROZEN. Do not change the bit loop, the OR-proof,
 * the recomposition, or the transcript encoding; it would stop being a baseline. The
 * ONE thing that is selectable is the arithmetic library underneath (see ArithBackend
 * below), because a baseline running circomlibjs against a candidate running
 * @noble/curves measures library choice as well as protocol and confounds the
 * comparison. Both backends compute the same group elements and emit byte-identical
 * proofs; test/crossgroup-eq-bits.test.ts asserts exactly that.
 *
 * Reachable via `AuthOrchestrator` with `legC: { kind: 'bits' }`.
 *
 * Proves that the master secret `ms` committed on the BLS12-381 side (P_bls,
 * tied to the BBS+ credential) equals the `ms` committed on Baby JubJub (C_bj,
 * opened by the Groth16 SNARK), WITHOUT revealing `ms` or any constant value.
 * See option1_hidden_ms_link_proof.md §3.4.
 *
 * Three links, all under one external Fiat–Shamir challenge `c` (in [0, ℓ)):
 *
 *   ① same-group:   P_bls opens to the BBS+ `ms`  (shares response sMs, nonce ρ_ms)
 *   ② cross-group:  P_bls and C_bj commit the same `ms`, proven bit-by-bit
 *   ③ in-circuit:   C_bj opens to the pseudonym's `ms`  (Leg B / SNARK — not here)
 *
 * Cross-group equality (②) — Chase–Ganesh–Mohassel style, via bits:
 *   ms = Σ_{i<n} 2^i b_i  (n = 250, so ms < ℓ_bj ≤ r_BLS — unambiguous in both groups)
 *   A_i = b_i·G_bls + α_i·H_bls      (BLS12-381 G1)
 *   B_i = b_i·G_bj  + β_i·H_bj       (Baby JubJub)
 *   t = Σ 2^i α_i,  r = Σ 2^i β_i   ⇒  Σ 2^i A_i = P_bls,  Σ 2^i B_i = C_bj  (verifier checks)
 *   Per bit: ONE OR-proof of  [clause0: A_i,B_i open to 0]  OR  [clause1: A_i,B_i open to 1].
 *     The shared clause index across both groups forces the SAME bit in both
 *     (booleanity + cross-group equality in a single gadget).
 *
 * Challenge space is Z_ℓ (ℓ = Baby JubJub subgroup order < r_BLS), so `c` and the
 * OR sub-challenges are valid scalars in BOTH groups (passed unreduced to each
 * curve's scalar-mult, which reduces internally).
 */
declare const mulG1: (P: import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>, s: bigint) => import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>;
type G1Point = ReturnType<typeof mulG1>;
/** Baby JubJub prime-subgroup order ℓ (both G_bj and H_bj have this order). */
export declare const L_BJ: bigint;
/** Default bit length of ms (ms < 2^250 < ℓ_bj). */
export declare const NBITS = 250;
/**
 * Which arithmetic library backs the group operations.
 *
 * This selector exists ONLY so the protocol comparison against crossgroup-bounded.ts
 * is not confounded by library choice. The protocol is identical under both: same bit
 * loop, same OR-proof, same transcript bytes. `test/crossgroup-eq-bits.test.ts` asserts
 * the two backends produce byte-identical proofs from the same randomness, and that
 * each verifies the other's.
 *
 *   'circomlibjs' — as originally shipped and as measured in halp_pic_cost_audit.md:
 *                   circomlibjs Baby JubJub (~7.2 ms/mul) and BLS12-381 G1 with no
 *                   wNAF tables (~3.2 ms/mul). This is what HALP actually cost.
 *   'noble'       — the same protocol on the same arithmetic the bounded construction
 *                   uses: @noble/curves throughout, fixed-base precomputation on all
 *                   four generators. This is the correct baseline for a protocol-only
 *                   speedup claim.
 */
export type ArithBackend = 'circomlibjs' | 'noble';
export interface Pt {
    x: bigint;
    y: bigint;
}
/**
 * Select the arithmetic backend and build its generators. Idempotent per backend;
 * calling it with a different backend switches and rebuilds.
 *
 * Defaults to 'noble'. The circomlibjs path is retained for the as-shipped measurement.
 */
export declare function init(which?: ArithBackend): Promise<void>;
/** The backend currently in effect, for benchmarks and test labelling. */
export declare const currentBackend: () => ArithBackend | null;
declare function bitsOf(ms: bigint, n: number): number[];
/** Per-bit OR-proof: clause j ∈ {0,1} = "A_i,B_i both open to bit j". c1 = c − c0 (mod ℓ). */
export interface BitProof {
    Ai: G1Point;
    Bi: Pt;
    TA0: G1Point;
    TB0: Pt;
    TA1: G1Point;
    TB1: Pt;
    c0: bigint;
    zA0: bigint;
    zB0: bigint;
    zA1: bigint;
    zB1: bigint;
}
export interface CrossGroupProof {
    Pbls: G1Point;
    Cbj: Pt;
    Tlink: G1Point;
    zt: bigint;
    bits: BitProof[];
    nbits: number;
}
export interface ProveResult {
    proof: CrossGroupProof;
    Cbj: Pt;
    r: bigint;
    t: bigint;
}
interface BitState {
    b: number;
    alpha: bigint;
    beta: bigint;
    rhoA: bigint;
    rhoB: bigint;
    cSim: bigint;
    zAsim: bigint;
    zBsim: bigint;
    Ai: G1Point;
    Bi: Pt;
    TA0: G1Point;
    TB0: Pt;
    TA1: G1Point;
    TB1: Pt;
}
interface ProveState {
    ms: bigint;
    t: bigint;
    r: bigint;
    Pbls: G1Point;
    Cbj: Pt;
    rhoMs: bigint;
    rhoT: bigint;
    Tlink: G1Point;
    bitStates: BitState[];
}
/**
 * Phase 1: build P_bls, C_bj, and every first-round commitment.
 * `rhoMs` is the BBS+ ms-nonce (from bbs-noble proveHiddenCommit) so link① shares it.
 */
export declare function proveCommit(ms: bigint, rhoMs: bigint, nbits?: number): {
    commitBytes: Uint8Array;
    state: ProveState;
    Cbj: Pt;
    r: bigint;
};
/**
 * Phase 2: with global challenge `c` (in [0,ℓ)) and the BBS+ ms-response `sMs`,
 * produce all responses. `sMs` is reused verbatim as link①'s ms-response.
 */
export declare function proveFinish(state: ProveState, c: bigint, _sMs: bigint): CrossGroupProof;
/** Convenience single-shot (caller supplies external `c` and `sMs`). */
export declare function proveCrossGroup(ms: bigint, rhoMs: bigint, c: bigint, sMs: bigint, nbits?: number): ProveResult;
/**
 * Verify the cross-group proof under challenge `c` and the BBS+ ms-response `sMs`.
 * (The caller separately checks that `c` matches the global transcript and that
 *  `sMs` is the value bbs-noble.verifyHidden returned — see §3.4 link ①.)
 */
export declare function verifyCrossGroup(proof: CrossGroupProof, c: bigint, sMs: bigint): boolean;
/** Serialize all first-round commitments (the bytes that must enter `c`). */
export declare function transcript(state: ProveState): Uint8Array;
/** Derive the global challenge in Z_ℓ from transcript bytes (+ optional extra, e.g. BBS commitments). */
export declare function challengeFromTranscript(commitBytes: Uint8Array, extra?: Uint8Array): bigint;
/** Reconstruct the same first-round-commitment bytes from a proof (verifier side). */
export declare function transcriptFromProof(p: CrossGroupProof): Uint8Array;
export declare const _internals: {
    readonly G_BLS: G1Point;
    readonly H_BLS: G1Point;
    blsCommit: (v: bigint, blind: bigint) => G1Point;
    bjCommit: (v: bigint, blind: bigint) => Pt;
    bjEq: (P: Pt, Q: Pt) => boolean;
    cL: (x: bigint) => bigint;
    bitsOf: typeof bitsOf;
    init: typeof init;
    currentBackend: () => ArithBackend | null;
};
export {};
