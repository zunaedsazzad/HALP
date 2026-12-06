/**
 * crossgroup-bounded.ts — Leg C: cross-group equality via a bounded response
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Same statement as crossgroup-eq-bits.ts: the master secret committed on
 * BLS12-381 (P_bls, tied to the BBS+ credential) equals the one committed on
 * Baby JubJub (C_bj, opened by the Groth16 circuit). Same three links:
 *
 *   ① same-group:   P_bls opens to the BBS+ `ms`  (shares response sMs, nonce ρ_ms)
 *   ② cross-group:  P_bls and C_bj commit the same `ms`   ← THIS is what changed
 *   ③ in-circuit:   C_bj opens to the pseudonym's `ms`  (Leg B / SNARK — not here)
 *
 * Why the bit decomposition was there, and why it is not needed
 * -------------------------------------------------------------
 * r_BLS ≈ 2^254.86 and ℓ_bj ≈ 2^250.60, so a Schnorr response z = k + c·ms
 * reduced mod one order is not the same integer as the response reduced mod the
 * other; no single z is well-defined in both groups. The bit version sidesteps
 * this by committing each bit separately (250 OR-proofs, ~13.7 s, 97.8 KiB).
 *
 * But that obstruction only bites when `ms` can approach the modulus. Bound `ms`
 * below 2^t and pick the nonce wide enough, and z = k_ms + c·ms *never wraps* —
 * it is the same integer on both sides, and one sigma protocol suffices. The
 * verifier's range check on z is what carries soundness.
 *
 * This is a classic technique (range-bounded responses for cross-group and
 * integer-commitment equality: Camenisch–Michels; the small-exponent case in
 * Chase–Ganesh–Mohassel, CRYPTO 2016). It is not novel here. What is ours is the
 * measurement: the general construction had never been benchmarked, it costs 98 %
 * of HALP's proof envelope, and bounding `ms` collapses it.
 *
 * Protocol (per repetition i = 1..R)
 * ----------------------------------
 *   k_ms,i ←$ [0, 2^(t+λc+λs))    k_ρ,i ←$ Z_ℓ    k_τ,i ←$ Z_r
 *   T_bj,i  = k_ms,i·G_bj  + k_ρ,i·H_bj
 *   T_bls,i = k_ms,i·G_bls + k_τ,i·H_bls
 *   c_i     = H("HALP_CG_V2" ‖ c ‖ params ‖ i) mod 2^λc   (c = global HALP challenge)
 *   z_ms,i  = k_ms,i + c_i·ms                            OVER ℤ — no reduction
 *   z_ρ,i   = k_ρ,i  + c_i·ρ   mod ℓ
 *   z_τ,i   = k_τ,i  + c_i·τ   mod r
 *
 * Verify, per repetition:
 *   0 ≤ z_ms,i < 2^(t+λc+λs+1)                           ← carries soundness
 *   z_ms,i·G_bj  + z_ρ,i·H_bj  == T_bj,i  + c_i·C_bj
 *   z_ms,i·G_bls + z_τ,i·H_bls == T_bls,i + c_i·P_bls
 * plus link ① exactly as before, under the FULL challenge c.
 *
 * Parameters
 * ----------
 * Three conditions, all checked by `assertParams`:
 *
 *   (1) no-wrap:     t + λc + λs + 1 ≤ 250          (so z < 2^250 < ℓ_bj < r_BLS)
 *   (2) extraction:  t + 2λc + λs + 1 ≤ 249         (see below)
 *   (3) soundness:   R · λc ≥ 128
 *
 * Statistical ZK is 2^-λs per repetition: k_ms is uniform on [0, 2^(t+λc+λs)) and
 * c_i·ms < 2^(t+λc), so z_ms is within 2^-λs of uniform.
 *
 * The `+1` in (1) is deliberate: an honest z_ms can exceed 2^(t+λc+λs) with
 * probability ~2^-λs, and widening the accepted range by one bit removes the
 * prover abort at the cost of one bit of extraction slack. Extracted values are
 * therefore bounded by 2^(t+λc+λs+1), still < ℓ_bj, so the committed value is
 * unambiguous in both groups.
 *
 * Condition (2) is the one that is easy to get wrong. Two accepting transcripts
 * for one repetition only give Δc·ms ≡ Δz in each group; concluding ms_bj = ms_bls
 * as *integers* needs Δc | Δz, which large challenges do not provide. Extraction
 * across two repetitions does: Δz_i·Δc_j ≡ Δz_j·Δc_i (mod ℓ) becomes an integer
 * identity once both sides are < ℓ/2, i.e. t + 2λc + λs + 1 ≤ 249. That forces the
 * extracted rational into lowest terms p/q with q | Δc_i for every i, so two
 * coprime challenge differences (probability ≈ 6/π² ≈ 0.61 per pair, over R
 * repetitions) give q = 1 and exact integer equality.
 *
 * Residual caveat, stated plainly: a prover that only ever answers challenges
 * sharing a common factor leaves extraction *relaxed* — a valid opening of
 * C_bj^q, P_bls^q for a known q < 2^λc rather than of C_bj, P_bls. Such a prover
 * has advantage (2·2^-λc)^R, i.e. 2^-120 at the default parameters.
 * PARAMS_CONSERVATIVE (λc = 1, Δc = ±1 always) has no such caveat at all — the
 * analysis does not even apply there — and is the choice if that matters more
 * than the constant factor.
 *
 * Verifier policy, not prover choice
 * ----------------------------------
 * (t, λc, λs, R) come from the verifier's CGParams. They are NOT read off the
 * wire. The bit version derived `nbits` from `proof.bits.length`, which let a
 * prover send nbits = 8 and commit only ms mod 256; that hole does not exist here.
 * The parameters are hashed into the transcript, so a mismatch fails Fiat–Shamir.
 */
import * as bj from './babyjub-noble';
declare const mulG1: (P: import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>, s: bigint) => import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>;
type G1Point = ReturnType<typeof mulG1>;
export declare const L_BJ: bigint;
/** BLS12-381 scalar field order r. */
export declare const R_BLS: bigint;
export interface CGParams {
    /** Bound on the master secret: ms < 2^t. */
    t: number;
    /** Challenge bit-length per repetition. */
    lc: number;
    /** Statistical zero-knowledge slack; ZK error is 2^-ls per repetition. */
    ls: number;
    /** Number of repetitions. */
    R: number;
}
/**
 * Shipped default.
 *
 * t=128 matches BLS12-381's ~126-bit security level, so a 128-bit master secret
 * costs nothing at the level the system actually provides — provided `ms` is never
 * used as a raw discrete-log exponent in a published group element (see
 * master-secret-manager.ts, which derives a full-width nym key precisely so this holds).
 *
 * λs sits at the ceiling `maxLambdaS(128, 16) = 88`. Statistical zero-knowledge is
 * 2^-λs per repetition, so setting λs below the ceiling buys nothing and costs the
 * security claim: at λs=48 the ZK error would be ~2^-46 across R repetitions, in a
 * system claiming 128-bit security. λs is paid for only in bits of z_ms — a byte or
 * two per repetition — so it should always be maximal for the chosen λc.
 *
 * no-wrap 128+16+88+1 = 233 ≤ 250 ✓ · extraction 128+32+88+1 = 249 ≤ 249 ✓
 * soundness 8·16 = 128 ✓ · statistical ZK 2^-88 per repetition · 1,552 B
 */
export declare const PARAMS_DEFAULT: CGParams;
/**
 * Binary challenges: Δc = ±1 always, so two transcripts extract `ms` exactly with
 * textbook special soundness and no relaxed-opening caveat at all.
 *
 * no-wrap 248 ≤ 250 ✓ · extraction 249 ≤ 249 ✓ · soundness 128·1 = 128 ✓
 * statistical ZK 2^-118 per repetition · 22,560 B
 */
export declare const PARAMS_CONSERVATIVE: CGParams;
/**
 * Middle operating point.
 *
 * no-wrap 241 ≤ 250 ✓ · extraction 249 ≤ 249 ✓ · soundness 16·8 = 128 ✓
 * statistical ZK 2^-104 per repetition · 2,960 B
 */
export declare const PARAMS_BALANCED: CGParams;
/** Bit-width of the accepted response range: z_ms < 2^zBits. */
export declare const zBits: (p: CGParams) => number;
/** Inclusive-exclusive upper bound on an accepted z_ms. */
export declare const zBound: (p: CGParams) => bigint;
/** Bytes needed to serialize z_ms. */
export declare const zBytes: (p: CGParams) => number;
/**
 * The largest statistical-ZK parameter admissible at `(t, λc)`.
 *
 * Both binding conditions cap λs:
 *   no-wrap     λs ≤ 249 − t − λc
 *   extraction  λs ≤ 248 − t − 2·λc
 * and the second is always the tighter of the two (for any λc ≥ 1), so it alone
 * determines the ceiling. There is never a reason to ship below it.
 */
export declare const maxLambdaS: (t: number, lc: number) => number;
export declare function assertParams(p: CGParams): void;
export type Pt = bj.Pt;
/** Uniform on [0, 2^bits) — drawn wide then masked, so exactly uniform, no bias. */
declare function randBits(bits: number): bigint;
/** One repetition of the bounded sigma protocol. */
export interface RepProof {
    Tbls: G1Point;
    Tbj: Pt;
    /** z_ms = k_ms + c_i·ms, an INTEGER in [0, 2^(t+λc+λs+1)) — not a field element. */
    zMs: bigint;
    zRho: bigint;
    zTau: bigint;
}
export interface CrossGroupProof {
    Pbls: G1Point;
    Cbj: Pt;
    Tlink: G1Point;
    zt: bigint;
    reps: RepProof[];
}
export interface ProveResult {
    proof: CrossGroupProof;
    Cbj: Pt;
    r: bigint;
    t: bigint;
}
interface RepState {
    kMs: bigint;
    kRho: bigint;
    kTau: bigint;
    Tbls: G1Point;
    Tbj: Pt;
}
interface ProveState {
    params: CGParams;
    ms: bigint;
    tau: bigint;
    rho: bigint;
    Pbls: G1Point;
    Cbj: Pt;
    rhoMs: bigint;
    rhoT: bigint;
    Tlink: G1Point;
    reps: RepState[];
}
/**
 * Per-repetition challenges, derived inside the module from the single global
 * challenge so the orchestrator's one-challenge contract is unchanged.
 */
export declare function repChallenges(c: bigint, p: CGParams): bigint[];
/**
 * Phase 1: build P_bls, C_bj, and every first-round commitment.
 * `rhoMs` is the BBS+ ms-nonce (from bbs-noble proveHiddenCommit) so link① shares it.
 */
export declare function proveCommit(ms: bigint, rhoMs: bigint, params?: CGParams): {
    commitBytes: Uint8Array;
    state: ProveState;
    Cbj: Pt;
    r: bigint;
};
/**
 * Phase 2: with the global challenge `c` (in [0,ℓ)) and the BBS+ ms-response
 * `sMs`, produce all responses. `sMs` is used verbatim as link①'s ms-response,
 * so it is not recomputed here.
 */
export declare function proveFinish(state: ProveState, c: bigint, _sMs?: bigint): CrossGroupProof;
/** Convenience single-shot (caller supplies external `c` and `sMs`). */
export declare function proveCrossGroup(ms: bigint, rhoMs: bigint, c: bigint, sMs: bigint, params?: CGParams): ProveResult;
/**
 * Verify under challenge `c` and the BBS+ ms-response `sMs`, against the
 * verifier's own `params`. The caller separately checks that `c` matches the
 * global transcript and that `sMs` is what bbs-noble.verifyHidden returned.
 */
export declare function verifyCrossGroup(proof: CrossGroupProof, c: bigint, sMs: bigint, params?: CGParams): boolean;
/**
 * Parameters enter the Fiat–Shamir hash, so a prover and verifier that disagree
 * on (t, λc, λs, R) derive different challenges and the proof fails rather than
 * silently verifying under weaker parameters than the verifier intended.
 */
declare function paramBytes(p: CGParams): Uint8Array;
/** Serialize all first-round commitments (the bytes that must enter `c`). */
export declare function transcript(state: ProveState): Uint8Array;
/** Reconstruct the same bytes from a proof (verifier side). */
export declare function transcriptFromProof(p: CrossGroupProof, params?: CGParams): Uint8Array;
/** Derive a challenge in Z_ℓ from transcript bytes (+ optional extra, e.g. BBS commitments). */
export declare function challengeFromTranscript(commitBytes: Uint8Array, extra?: Uint8Array): bigint;
/**
 * Compact wire encoding. At PARAMS_DEFAULT this is 160 + 8·174 = 1,552 bytes,
 * against 100,160 for the bit version.
 *
 *   header  P_bls 48 ‖ C_bj 32 ‖ T_link 48 ‖ z_t 32
 *   per rep T_bls 48 ‖ T_bj 32 ‖ z_ms ⌈zBits/8⌉ ‖ z_ρ 32 ‖ z_τ 32
 */
export declare function serialize(proof: CrossGroupProof, params?: CGParams): Uint8Array;
export declare function deserialize(buf: Uint8Array, params?: CGParams): CrossGroupProof;
/** Exact wire size in bytes at these parameters (no allocation). */
export declare const proofSize: (params?: CGParams) => number;
export declare const _internals: {
    G_BLS: import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>;
    H_BLS: import("@noble/curves/abstract/weierstrass").WeierstrassPoint<bigint>;
    blsCommit: (v: bigint, blind: bigint) => G1Point;
    cL: (x: bigint) => bigint;
    cR: (x: bigint) => bigint;
    randBits: typeof randBits;
    paramBytes: typeof paramBytes;
};
export {};
