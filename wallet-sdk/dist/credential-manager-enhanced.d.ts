/**
 * Enhanced Credential Manager with Master Secret and Commitment Support
 * Integrates privacy-preserving credential issuance with BBS+ signatures
 */
export interface W3CVerifiableCredential {
    '@context': string[];
    id: string;
    type: string[];
    issuer: {
        id: string;
        name?: string;
    } | string;
    validFrom: string;
    validUntil?: string;
    credentialSubject: {
        id?: string;
        pseudonym?: string;
        commitment?: string;
        [key: string]: any;
    };
    credentialStatus?: any;
    proof?: any;
}
export interface CredentialRequestOptions {
    holderDid: string;
    attributes: Record<string, any>;
    revealedAttributes: string[];
    credentialSchema: string;
    issuerEndpoint: string;
}
export interface IssuanceResponse {
    success: boolean;
    verifiableCredential?: W3CVerifiableCredential;
    error?: string;
}
/**
 * Enhanced Credential Manager
 * Handles privacy-preserving credential issuance with master secrets
 */
export declare class EnhancedCredentialManager {
    private credentials;
    private msManager;
    private paramsManager;
    private commitmentProtocol;
    constructor();
    /**
     * Initialize the credential manager
     * Loads public parameters for commitment scheme
     */
    initialize(paramsFilePath?: string): Promise<void>;
    /**
     * Setup master secret for a holder DID
     * This should be done once per holder
     */
    setupMasterSecret(holderDid: string): Promise<void>;
    /**
     * Request a credential using privacy-preserving commitment protocol
     *
     * @param options - Credential request options
     * @returns Issued W3C Verifiable Credential with BBS+ signature
     */
    requestCredentialWithCommitment(options: CredentialRequestOptions): Promise<W3CVerifiableCredential>;
    /**
     * Send commitment request to issuer endpoint
     */
    private sendCommitmentRequest;
    /**
     * Verify credential is bound to master secret and store it
     */
    private verifyAndStoreCredential;
    /**
     * Store W3C VC securely
     */
    storeCredential(credential: W3CVerifiableCredential): Promise<boolean>;
    /**
     * Get credential by ID
     */
    getCredential(id: string): Promise<W3CVerifiableCredential | null>;
    /**
     * Get all credentials
     */
    getAllCredentials(): Promise<W3CVerifiableCredential[]>;
    /**
     * Legacy: Request credential without commitment (backward compatible)
     */
    requestCredential(issuerUrl: string, payload: any): Promise<W3CVerifiableCredential>;
    /**
     * Validate W3C VC format
     */
    private isValidW3CCredential;
    /**
     * Get master secret metadata
     */
    getMasterSecretMetadata(holderDid: string): Promise<import("./master-secret-manager").MasterSecretMetadata | null>;
    /**
     * Check if master secret exists
     */
    hasMasterSecret(holderDid: string): Promise<boolean>;
}
declare const _default: EnhancedCredentialManager;
export default _default;
