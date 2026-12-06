/**
 * Pedersen Commitment Protocol (Baby JubJub)
 *
 * Implements Pedersen commitments and Schnorr zero-knowledge proofs
 * on the Baby JubJub curve for privacy-preserving credential issuance.
 *
 * The commitment C = ms·G + r·H is:
 * - Created by the holder during issuance
 * - Proven via Schnorr sigma protocol (lightweight, no SNARK)
 * - Verified by the issuer before signing the credential
 * - Embedded in the BBS+ credential as message[0]
 * - Later verified inside the Groth16 SNARK at authentication time
 */
export interface CommitmentData {
    /** Commitment x-coordinate */
    Cx: bigint;
    /** Commitment y-coordinate */
    Cy: bigint;
    /** Commitment as hex string (Cx || Cy, for BBS+ message[0]) */
    commitmentHex: string;
    /** Blinding factor (kept private) */
    blindingFactor: bigint;
}
export interface ZeroKnowledgeProof {
    /** Commitment point */
    Cx: bigint;
    Cy: bigint;
    /** Schnorr proof commitment T */
    Tx: bigint;
    Ty: bigint;
    /** Fiat-Shamir challenge */
    challenge: bigint;
    /** Responses */
    s_ms: bigint;
    s_r: bigint;
    /** Replay protection nonce */
    nonce: Uint8Array;
}
export interface CommitmentRequest {
    holderDid: string;
    pseudonym: Uint8Array;
    /** Baby JubJub commitment as hex string (Cx || Cy) */
    commitment: string;
    proof: ZeroKnowledgeProof;
    revealedAttributes: Record<string, any>;
    credentialSchema: string;
    timestamp: number;
    nonce: Uint8Array;
}
/**
 * Pedersen Commitment Protocol Implementation (Baby JubJub)
 */
export declare class CommitmentProtocol {
    private initialized;
    constructor();
    /**
     * Ensure Baby JubJub is initialized
     */
    private ensureInit;
    /**
     * Create Baby JubJub Pedersen commitment: C = ms·G + r·H
     *
     * @param masterSecret - Holder's master secret
     * @param blindingFactor - Optional blinding factor (generated if not provided)
     * @returns Commitment data with point coordinates and blinding factor
     */
    createCommitment(masterSecret: bigint, blindingFactor?: bigint): Promise<CommitmentData>;
    /**
     * Generate Schnorr zero-knowledge proof of commitment opening.
     * Proves knowledge of (ms, r) such that C = ms·G + r·H.
     * Uses Schnorr sigma protocol with Fiat-Shamir transform.
     */
    generateProof(masterSecret: bigint, blindingFactor: bigint, Cx: bigint, Cy: bigint, context: Uint8Array): Promise<ZeroKnowledgeProof>;
    /**
     * Verify Schnorr zero-knowledge proof.
     * Verifies that prover knows (ms, r) opening of commitment.
     */
    verifyProof(proof: ZeroKnowledgeProof, context: Uint8Array): Promise<boolean>;
    /**
     * Create complete commitment request for credential issuance
     */
    createCommitmentRequest(holderDid: string, pseudonym: Uint8Array, masterSecret: bigint, allAttributes: Record<string, any>, revealedAttributeKeys: string[], credentialSchema: string): Promise<{
        request: CommitmentRequest;
        blindingFactor: bigint;
    }>;
}
export default CommitmentProtocol;
