/**
 * Master Secret Manager
 * Manages generation, storage, and retrieval of master secrets
 * Provides pseudonym derivation for privacy-preserving credential issuance
 */
export interface MasterSecretMetadata {
    pseudonym: string;
    /**
     * Bit bound of the stored secret. Secrets minted before the 128-bit bound have no
     * `msBits` and are rejected on retrieval: they are out of range for Leg C, and their
     * pseudonyms were derived as ms·G rather than from a hashed key. Regenerate.
     */
    msBits?: number;
    createdAt: number;
    version: number;
}
export interface PseudonymData {
    pseudonym: Uint8Array;
    context: string;
}
/**
 * Master Secret Manager
 */
export declare class MasterSecretManager {
    private storage;
    constructor();
    /**
     * Generate a new master secret for holder
     * Returns metadata only (never exposes the actual secret)
     */
    generateMasterSecret(holderDid: string): Promise<MasterSecretMetadata>;
    /**
     * Derive context-specific pseudonym for unlinkability
     * Different contexts produce unlinkable pseudonyms
     *
     * @param holderDid - Holder's DID
     * @param context - Context string (e.g., "credential:UniversityDegree")
     * @returns Context-specific pseudonym
     */
    deriveContextPseudonym(holderDid: string, context: string): Promise<PseudonymData>;
    /**
     * Get base pseudonym (derived from master secret)
     */
    getBasePseudonym(holderDid: string): Promise<Uint8Array>;
    /**
     * Get master secret (internal use only - use carefully!)
     */
    getMasterSecret(holderDid: string): Promise<bigint>;
    /**
     * Check if master secret exists for DID
     */
    hasMasterSecret(holderDid: string): Promise<boolean>;
    /**
     * Get metadata for master secret
     */
    getMetadata(holderDid: string): Promise<MasterSecretMetadata | null>;
    /**
     * Delete master secret (WARNING: This will invalidate all credentials!)
     */
    deleteMasterSecret(holderDid: string): Promise<boolean>;
}
declare const _default: MasterSecretManager;
export default _default;
