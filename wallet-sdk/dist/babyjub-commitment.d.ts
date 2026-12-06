/**
 * Baby JubJub Pedersen Commitment and Schnorr Proof
 *
 * Implements Pedersen commitments on the Baby JubJub curve (embedded in BN254).
 * This allows:
 * - Lightweight Schnorr proofs at issuance (no SNARK needed)
 * - Native verification inside BN254 Groth16 circuits at authentication
 * - Single commitment for both BBS+ binding and SNARK verification
 *
 * Baby JubJub is a twisted Edwards curve defined over the BN254 scalar field:
 *   a·x² + y² = 1 + d·x²·y²
 *   a = 168700, d = 168696
 *   Subgroup order l ≈ 2^251
 *
 * Uses circomlibjs for exact compatibility with circomlib circuits.
 */
/**
 * Baby JubJub point representation
 */
export interface BabyJubPoint {
    x: bigint;
    y: bigint;
}
/**
 * Pedersen commitment data
 */
export interface BabyJubCommitmentData {
    /** Commitment point x-coordinate */
    Cx: bigint;
    /** Commitment point y-coordinate */
    Cy: bigint;
    /** Blinding factor (kept private) */
    blindingFactor: bigint;
}
/**
 * Schnorr proof of knowledge of commitment opening
 */
export interface BabyJubSchnorrProof {
    /** Commitment point (Cx, Cy) */
    Cx: bigint;
    Cy: bigint;
    /** Random commitment T = k_ms·G + k_r·H */
    Tx: bigint;
    Ty: bigint;
    /** Fiat-Shamir challenge */
    challenge: bigint;
    /** Response s_ms = k_ms + c·ms mod l */
    s_ms: bigint;
    /** Response s_r = k_r + c·r mod l */
    s_r: bigint;
    /** Nonce for replay protection */
    nonce: Uint8Array;
}
/**
 * Baby JubJub Pedersen Commitment Implementation
 *
 * C = ms·G + r·H
 * where G is the standard Baby JubJub base point (BASE8)
 * and H is a deterministically derived independent generator.
 */
export declare class BabyJubCommitment {
    private static babyjub;
    private static F;
    private static initialized;
    private static initPromise;
    private static G;
    private static H;
    /**
     * Initialize Baby JubJub curve
     */
    static init(): Promise<void>;
    /**
     * Derive independent generator H using "nothing up my sleeve" approach.
     * Hashes a domain string and maps to a Baby JubJub point.
     *
     * The specific coordinates must match BASE_H in halp-auth.circom.
     */
    private static deriveGeneratorH;
    /**
     * Ensure initialization
     */
    private static ensureInit;
    /**
     * Generate a random scalar in the Baby JubJub subgroup
     */
    static randomScalar(): bigint;
    /**
     * Scalar multiplication: scalar·point on Baby JubJub
     */
    private static mulPoint;
    /**
     * Point addition on Baby JubJub
     */
    private static addPoints;
    /**
     * Convert internal point to bigint coordinates
     */
    private static pointToBigInt;
    /**
     * Create Pedersen commitment: C = ms·G + r·H
     *
     * @param masterSecret - Holder's master secret
     * @param blindingFactor - Optional blinding factor (generated if not provided)
     * @returns Commitment data with point coordinates and blinding factor
     */
    static createCommitment(masterSecret: bigint, blindingFactor?: bigint): BabyJubCommitmentData;
    /**
     * Generate Schnorr proof of knowledge of commitment opening.
     * Proves knowledge of (ms, r) such that C = ms·G + r·H
     * Uses Fiat-Shamir transform for non-interactive proof.
     */
    static generateSchnorrProof(masterSecret: bigint, blindingFactor: bigint, Cx: bigint, Cy: bigint, context: Uint8Array): BabyJubSchnorrProof;
    /**
     * Verify Schnorr proof of commitment opening.
     *
     * Checks: s_ms·G + s_r·H == T + c·C
     */
    static verifySchnorrProof(proof: BabyJubSchnorrProof, context: Uint8Array): boolean;
    /**
     * Compute Fiat-Shamir challenge from commitment, proof commitment, and context
     */
    private static computeChallenge;
    /**
     * Serialize commitment to hex string (Cx || Cy, 64 bytes total)
     * This format is used as the BBS+ signed message at index 0
     */
    static commitmentToHex(Cx: bigint, Cy: bigint): string;
    /**
     * Deserialize commitment from hex string
     */
    static commitmentFromHex(hex: string): BabyJubPoint;
    /**
     * Get generator point G (Baby JubJub BASE8)
     */
    static getGeneratorG(): BabyJubPoint;
    /**
     * Get generator point H (independent blinding generator)
     */
    static getGeneratorH(): BabyJubPoint;
    /**
     * Check if a point is on the Baby JubJub curve
     */
    static isOnCurve(x: bigint, y: bigint): boolean;
}
export default BabyJubCommitment;
