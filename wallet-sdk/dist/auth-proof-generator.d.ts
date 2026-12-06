/**
 * Authentication Proof Generator for HALP System
 *
 * Phase 2 of Authentication: Proof Generation
 *
 * This module handles the complete proof generation process:
 * 1. Session nonce selection
 * 2. Pseudonym derivation: P = Poseidon(ms, nonce, domain)
 * 3. Nullifier computation: Nf = Poseidon(ms, domainHash) — STATIC per domain
 * 4. Non-membership proof retrieval from registry
 * 5. zk-SNARK proof generation (commitment uses Baby JubJub Pedersen)
 *
 * Supports two modes:
 * - Legacy mode: Demo SNARK proof (for testing without circuit)
 * - Hybrid mode: Real snarkjs + BBS+ proofs (production)
 */
import { AuthChallenge, AuthenticationPackage, MerkleNonMembershipProof } from './auth-types';
/**
 * Session-specific pseudonym data
 */
export interface SessionPseudonymData {
    pseudonym: string;
    pseudonymRaw: bigint;
    masterSecret: bigint;
    sessionNonce: bigint;
    domain: string;
}
/**
 * Authentication proof data (before SNARK generation)
 */
export interface AuthProofData {
    pseudonym: SessionPseudonymData;
    nullifier: {
        nullifier: string;
        nullifierRaw: bigint;
        domain: string;
    };
    merkleProof: MerkleNonMembershipProof;
    challenge: AuthChallenge;
}
/**
 * SNARK proof structure (Groth16)
 */
export interface SnarkProof {
    pi_a: string[];
    pi_b: string[][];
    pi_c: string[];
    protocol: string;
    curve: string;
}
/**
 * Authentication Proof Generator
 */
export declare class AuthProofGenerator {
    private registryServiceUrl;
    constructor(registryServiceUrl?: string);
    /**
     * Generate complete authentication proof
     *
     * @param holderDid - Holder's DID (for master secret retrieval)
     * @param credentialId - Unique credential identifier
     * @param challenge - Challenge received from verifier
     * @returns Complete authentication package
     */
    generateAuthenticationProof(holderDid: string, credentialId: string, challenge: AuthChallenge): Promise<AuthenticationPackage>;
    /**
     * Derive session-specific pseudonym
     *
     * Formula: P = Poseidon(ms, nonce, H(domain))
     *
     * This ensures:
     * - Different sessions produce different pseudonyms (due to nonce)
     * - Same holder can't be linked across domains
     * - Pseudonym is deterministic for same inputs
     */
    private deriveSessionPseudonym;
    /**
     * Get non-membership proof from registry
     */
    private getNonMembershipProof;
    /**
     * Generate zk-SNARK proof
     *
     * The proof attests to:
     * 1. Knowledge of master secret ms
     * 2. Correct pseudonym computation: P = Poseidon(ms, n, d)
     * 3. Correct nullifier computation: Nf = Poseidon(credID, n, d)
     * 4. Commitment opening: C = Poseidon(ms, r)
     * 5. Non-membership of nullifier in registry
     *
     * Uses snarkjs when circuit is available, otherwise demo mode.
     */
    private generateSnarkProof;
    /**
     * Generate demo proof (simulates snarkjs output)
     */
    private generateDemoProof;
    /**
     * Request authentication challenge from verifier
     */
    requestChallenge(verifierUrl: string, domain: string): Promise<AuthChallenge>;
    /**
     * Submit authentication proof to verifier
     */
    submitProof(verifierUrl: string, authPackage: AuthenticationPackage): Promise<{
        success: boolean;
        sessionToken?: string;
        error?: string;
    }>;
    /**
     * Complete authentication flow (convenience method)
     */
    authenticate(holderDid: string, credentialId: string, verifierUrl: string, domain: string): Promise<{
        success: boolean;
        sessionToken?: string;
        pseudonym?: string;
        error?: string;
    }>;
}
declare const _default: AuthProofGenerator;
export default _default;
