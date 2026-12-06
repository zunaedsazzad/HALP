/**
 * Hybrid Proof Generator for HALP System
 *
 * Generates both:
 * 1. BBS+ selective disclosure proof for credential attributes (generated FIRST)
 * 2. zk-SNARK proof (Groth16) for identity claims (pseudonym, nullifier, commitment binding)
 *
 * Nullifier Design (Revocation-Ready):
 * - Nf = Poseidon(masterSecret, domainHash) — STATIC per domain
 * - Same user + same domain = same Nf every time
 * - Enables verifier to revoke/ban specific nullifiers via the Indexed Merkle Tree
 *
 * Replay Protection:
 * - sessionNonce is a SNARK public input (NOT in the nullifier hash)
 * - It is baked into the Groth16 proof via a dummy constraint
 * - Replayed proofs fail because the verifier issues new sessionNonces
 *
 * Proof Binding (Fiat-Shamir "wax seal"):
 * - BBS+ proof is generated first with commitment HIDDEN (never revealed)
 * - bbsFingerprint = Poseidon(bbsProofBytes) — hash of the BBS+ proof bytes
 * - SNARK includes bbsFingerprint as a public input
 * - Verifier re-derives the fingerprint and checks it matches the SNARK public input
 */
import { AuthChallenge } from './auth-types';
export interface SnarkProof {
    pi_a: string[];
    pi_b: string[][];
    pi_c: string[];
    protocol: string;
    curve: string;
}
export interface BBSSelectiveDisclosureProof {
    /** The BBS+ proof bytes (base64) */
    proof: string;
    /** Indices of revealed messages */
    revealedIndices: number[];
    /** Revealed message values */
    revealedMessages: Record<number, string>;
    /** Issuer's public key (for verification) */
    issuerPublicKey: string;
    /** Total number of messages in the credential */
    nonce: string;
}
/**
 * Complete Hybrid Authentication Proof
 */
export interface HybridAuthProof {
    snarkProof: SnarkProof;
    /** SNARK public inputs */
    publicInputs: SnarkPublicInputs;
    bbsProof?: BBSSelectiveDisclosureProof;
    /** Baby JubJub commitment x-coordinate (hex) */
    commitmentX: string;
    /** Baby JubJub commitment y-coordinate (hex) */
    commitmentY: string;
}
/**
 * SNARK public inputs
 */
export interface SnarkPublicInputs {
    pseudonym: string;
    /** Nf = Poseidon(masterSecret, domainHash) — STATIC per domain for revocation */
    nullifier: string;
    /** Baby JubJub Pedersen commitment x-coordinate */
    commitmentX: string;
    /** Baby JubJub Pedersen commitment y-coordinate */
    commitmentY: string;
    registryRoot: string;
    challenge: string;
    /** Poseidon hash of BBS+ proof bytes — binds the two proofs without revealing static values */
    bbsFingerprint: string;
    /** Session nonce — public input for replay protection (NOT in nullifier hash) */
    sessionNonce: string;
}
/**
 * Complete Hybrid Authentication Package
 */
export interface HybridAuthPackage {
    /** Challenge ID for lookup */
    challengeId: string;
    /** Original challenge value */
    challenge: string;
    /** The hybrid proof */
    hybridProof: HybridAuthProof;
    /** Session-specific pseudonym */
    pseudonym: string;
    /** Nullifier for replay prevention */
    nullifier: string;
    /** Domain being authenticated for */
    domain: string;
    /** Registry root at proof time */
    registryRoot: string;
    /** Proof generation timestamp */
    timestamp: number;
}
/**
 * Stored credential data needed for proof generation
 */
export interface StoredCredential {
    id: string;
    credential: any;
    bbsSignature: string;
    /** Baby JubJub commitment x-coordinate (hex) */
    commitmentX: string;
    /** Baby JubJub commitment y-coordinate (hex) */
    commitmentY: string;
    /** Baby JubJub commitment as single hex string (Cx || Cy) for BBS+ message[0] */
    commitmentHex: string;
    blindingFactor: string;
    issuerPublicKey: string;
}
/**
 * Hybrid Proof Generator
 *
 * Generates proofs that combine:
 * - SNARK: Proves identity claims without revealing master secret
 * - BBS+: Enables selective disclosure of credential attributes
 */
export declare class HybridProofGenerator {
    private registryServiceUrl;
    private circuitReady;
    constructor(registryServiceUrl?: string);
    /**
     * Initialize the circuit (load WASM and zkey)
     */
    initialize(): Promise<void>;
    /**
     * Check if real circuit is available
     */
    isCircuitReady(): boolean;
    /**
     * Generate complete hybrid authentication proof
     */
    generateHybridProof(holderDid: string, credential: StoredCredential, challenge: AuthChallenge, revealedAttributeIndices?: number[]): Promise<HybridAuthPackage>;
    /**
     * Generate zk-SNARK proof using snarkjs
     */
    private generateSnarkProof;
    /**
     * Generate demo SNARK proof (for testing without circuit)
     */
    private generateDemoSnarkProof;
    /**
     * Generate BBS+ selective disclosure proof
     * Uses real @mattrglobal/bbs-signatures blsCreateProof()
     */
    private generateBBSSelectiveProof;
    /**
     * Compute the BBS+ proof fingerprint ("wax seal").
     *
     * This hashes the BBS+ proof bytes using Poseidon to produce a single
     * field element that is included as a SNARK public input. The verifier
     * re-derives this hash from the received BBS+ proof and checks it
     * matches, cryptographically binding the two proofs together.
     *
     * This is the core of the Fiat-Shamir-inspired binding that replaces
     * the old (broken) mechanism of revealing commitment as message[0].
     */
    private computeBbsFingerprint;
    /**
     * Get non-membership proof from registry
     */
    private getNonMembershipProof;
    /**
     * Verify hybrid proof locally (for testing)
     */
    verifyLocally(authPackage: HybridAuthPackage): Promise<boolean>;
}
declare const _default: HybridProofGenerator;
export default _default;
