/**
 * auth-orchestrator.ts — HALP Option 1 authentication-time binding (Stage 4)
 *
 * ⚠️  RESEARCH PROTOTYPE — NOT audited production cryptography.
 *
 * Ties the three legs together under ONE Fiat–Shamir challenge (design §3.5):
 *
 *   Leg A — bbs-noble hidden-ms proof of the credential signature (hides ms)
 *   Leg B — Groth16 SNARK: opens C_bj and derives pseudonym/nullifier (EXISTING circuit)
 *   Leg C — cross-group equality: proves Leg A's ms == Leg B's C_bj ms
 *
 *   c = H( legA first-round commitments ‖ legC commit bytes ‖ pseudonym ‖ nullifier
 *          ‖ domainHash ‖ sessionNonce ) mod ℓ
 *
 * This module owns Legs A + C and the shared challenge, and surfaces (C_bj, r) so
 * the caller can drive the existing SNARK (Leg B) with commitmentX/Y = C_bj and
 * blindingFactor = r. The verifier here checks A + C + the shared challenge and the
 * C_bj↔SNARK-public-input consistency; the Groth16 verification itself stays in the
 * existing verifier service.
 *
 * Leg C has two interchangeable backends, selected per call by `LegCConfig`:
 *
 *   'bounded' (default) — crossgroup-bounded.ts. One sigma protocol with a
 *                         range-checked response, given ms < 2^t. ~12 ms / 844 B.
 *   'bits'              — crossgroup-eq-bits.ts. The original Chase–Ganesh–Mohassel
 *                         bit decomposition, kept as the measured baseline for the
 *                         evaluation. ~13.7 s / 97.8 KiB. Requires `await bits.init()`
 *                         before use.
 *
 * The two are wire-incompatible by construction, and the choice is verifier policy:
 * `verifyAuth` uses its own config, never anything read off the proof.
 */
import * as bbs from './bbs-noble';
import * as bounded from './crossgroup-bounded';
import * as bits from './crossgroup-eq-bits';
export type LegCConfig = {
    kind: 'bounded';
    params?: bounded.CGParams;
} | {
    kind: 'bits';
    nbits?: number;
};
export declare const LEGC_DEFAULT: LegCConfig;
export declare const PARAMS_DEFAULT_CG: bounded.CGParams;
export declare const PARAMS_BALANCED_CG: bounded.CGParams;
export declare const PARAMS_CONSERVATIVE_CG: bounded.CGParams;
export type LegCProof = bounded.CrossGroupProof | bits.CrossGroupProof;
export interface AuthProveInput {
    sig: bbs.Signature;
    ms: bigint;
    scalars: bigint[];
    revealedIdx: number[];
    pseudonym: bigint;
    nullifier: bigint;
    domainHash: bigint;
    sessionNonce: bigint;
    /** Leg C backend + parameters. Defaults to the bounded proof at PARAMS_DEFAULT. */
    legC?: LegCConfig;
}
export interface AuthPackage {
    legA: bbs.HiddenProof;
    legC: LegCProof;
    commitmentX: string;
    commitmentY: string;
    blindingFactorHex: string;
    pseudonym: string;
    nullifier: string;
    domainHash: string;
    sessionNonce: string;
    revealedScalars: Record<number, string>;
}
export interface SnarkLegBInputs {
    commitmentX: string;
    commitmentY: string;
    blindingFactor: string;
    pseudonym: string;
    nullifier: string;
    domainHash: string;
    sessionNonce: string;
}
export declare function proveAuth(input: AuthProveInput): AuthPackage;
/** Inputs to feed the existing Groth16 generator (Leg B). C_bj is per-session fresh. */
export declare function snarkLegBInputs(pkg: AuthPackage): SnarkLegBInputs;
export interface AuthVerifyResult {
    ok: boolean;
    reason?: string;
    sMs?: bigint;
}
/**
 * Verify Legs A + C and the shared challenge. (Leg B Groth16 verification is done
 * by the existing verifier; pass its public commitment via `snarkCommitment` to
 * enforce C_bj consistency — design §3.4 ③.)
 */
export declare function verifyAuth(pk: ReturnType<typeof bbs.ser.g2FromHex>, pkg: AuthPackage, snarkCommitment?: {
    commitmentX: string;
    commitmentY: string;
}, legCConfig?: LegCConfig): AuthVerifyResult;
