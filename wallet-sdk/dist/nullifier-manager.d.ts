/**
 * Nullifier Manager for HALP Authentication
 *
 * Nullifiers are STATIC per-domain identifiers that enable revocation.
 * The same user authenticating to the same domain always produces the
 * same nullifier, allowing the verifier to ban/revoke specific users
 * via the Indexed Merkle Tree.
 *
 * Nullifier = Poseidon(MasterSecret, DomainHash)
 *
 * NOTE: sessionNonce is intentionally EXCLUDED from the nullifier hash.
 * Replay protection is handled separately by including sessionNonce as
 * a public input in the SNARK circuit (baked into the Groth16 proof).
 */
export interface NullifierData {
    /** The computed nullifier (hex encoded) */
    nullifier: string;
    /** Raw nullifier as bigint */
    nullifierRaw: bigint;
    /** Domain used */
    domain: string;
}
/**
 * Nullifier Manager
 * Handles nullifier derivation for authentication sessions
 */
export declare class NullifierManager {
    /**
     * Derive a nullifier for a domain
     *
     * The nullifier is deterministically computed from:
     * - Master Secret: The user's long-lived secret
     * - Domain: Service domain being authenticated to
     *
     * Formula: Nf = Poseidon(masterSecret, H(domain))
     *
     * This produces a STATIC nullifier per (user, domain) pair, enabling:
     * - Revocation: The verifier can ban a specific Nf in the Merkle Tree
     * - Double-use detection: Same Nf means same user on same domain
     *
     * Replay protection is NOT done here — it is handled by the sessionNonce
     * being a public input in the SNARK circuit.
     *
     * @param masterSecret - User's master secret (bigint)
     * @param domain - Service domain identifier
     * @returns NullifierData containing the nullifier
     */
    static deriveNullifier(masterSecret: bigint, domain: string): NullifierData;
    /**
     * Generate a fresh session nonce
     *
     * The session nonce is used for:
     * 1. Pseudonym derivation: P = Poseidon(ms, nonce, domain) — makes pseudonyms unlinkable
     * 2. Replay protection: Included as a SNARK public input (baked into Groth16 proof)
     *
     * It is NOT used in the nullifier hash.
     *
     * @returns Random session nonce in BLS12-381 scalar field
     */
    static generateSessionNonce(): bigint;
    /**
     * Verify nullifier computation (for testing)
     *
     * @param masterSecret - Master secret
     * @param domain - Domain
     * @param expectedNullifier - Expected nullifier hex
     * @returns True if nullifier matches
     */
    static verifyNullifier(masterSecret: bigint, domain: string, expectedNullifier: string): boolean;
}
export default NullifierManager;
