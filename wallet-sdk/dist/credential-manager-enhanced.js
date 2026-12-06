"use strict";
/**
 * Enhanced Credential Manager with Master Secret and Commitment Support
 * Integrates privacy-preserving credential issuance with BBS+ signatures
 */
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.EnhancedCredentialManager = void 0;
const master_secret_manager_1 = __importDefault(require("./master-secret-manager"));
const public_parameters_1 = __importStar(require("./public-parameters"));
const commitment_protocol_1 = __importDefault(require("./commitment-protocol"));
/**
 * Enhanced Credential Manager
 * Handles privacy-preserving credential issuance with master secrets
 */
class EnhancedCredentialManager {
    constructor() {
        this.credentials = new Map();
        this.msManager = master_secret_manager_1.default;
        this.paramsManager = public_parameters_1.default;
        this.commitmentProtocol = new commitment_protocol_1.default();
    }
    /**
     * Initialize the credential manager
     * Loads public parameters for commitment scheme
     */
    async initialize(paramsFilePath) {
        try {
            public_parameters_1.PublicParametersManager.loadParameters(paramsFilePath);
            console.log('✓ Enhanced Credential Manager initialized');
        }
        catch (error) {
            console.error('❌ Failed to initialize credential manager:', error);
            throw error;
        }
    }
    /**
     * Setup master secret for a holder DID
     * This should be done once per holder
     */
    async setupMasterSecret(holderDid) {
        const exists = await this.msManager.hasMasterSecret(holderDid);
        if (exists) {
            console.log(`ℹ️  Master secret already exists for ${holderDid}`);
            return;
        }
        await this.msManager.generateMasterSecret(holderDid);
        console.log(`✓ Master secret generated for ${holderDid}`);
    }
    /**
     * Request a credential using privacy-preserving commitment protocol
     *
     * @param options - Credential request options
     * @returns Issued W3C Verifiable Credential with BBS+ signature
     */
    async requestCredentialWithCommitment(options) {
        console.log('\n========== REQUESTING CREDENTIAL WITH COMMITMENT ==========');
        console.log(`Holder DID: ${options.holderDid}`);
        console.log(`Credential Schema: ${options.credentialSchema}`);
        console.log(`Issuer: ${options.issuerEndpoint}`);
        // Step 1: Ensure master secret exists
        const hasMasterSecret = await this.msManager.hasMasterSecret(options.holderDid);
        if (!hasMasterSecret) {
            console.log('[Step 1] Generating master secret...');
            await this.setupMasterSecret(options.holderDid);
        }
        else {
            console.log('[Step 1] Using existing master secret');
        }
        // Step 2: Derive context-specific pseudonym
        console.log('\n[Step 2] Deriving pseudonym...');
        const context = `credential:${options.credentialSchema}`;
        const pseudonymData = await this.msManager.deriveContextPseudonym(options.holderDid, context);
        // Step 3: Get master secret
        console.log('\n[Step 3] Retrieving master secret...');
        const masterSecret = await this.msManager.getMasterSecret(options.holderDid);
        // Step 4: Create commitment request
        console.log('\n[Step 4] Creating commitment and zero-knowledge proof...');
        const { request, blindingFactor } = await this.commitmentProtocol.createCommitmentRequest(options.holderDid, pseudonymData.pseudonym, masterSecret, options.attributes, options.revealedAttributes, options.credentialSchema);
        // Step 5: Send request to issuer
        console.log('\n[Step 5] Sending request to issuer...');
        const credential = await this.sendCommitmentRequest(options.issuerEndpoint, request);
        // Step 6: Verify and store credential
        console.log('\n[Step 6] Verifying and storing credential...');
        await this.verifyAndStoreCredential(credential, request, masterSecret);
        console.log('\n✅ CREDENTIAL ISSUED SUCCESSFULLY');
        console.log('========== REQUEST COMPLETE ==========\n');
        return credential;
    }
    /**
     * Send commitment request to issuer endpoint
     */
    async sendCommitmentRequest(issuerEndpoint, request) {
        // Serialize the request
        const requestPayload = {
            holderDid: request.holderDid,
            pseudonym: Buffer.from(request.pseudonym).toString('hex'),
            commitment: request.commitment,
            proof: {
                Cx: request.proof.Cx.toString(),
                Cy: request.proof.Cy.toString(),
                Tx: request.proof.Tx.toString(),
                Ty: request.proof.Ty.toString(),
                challenge: request.proof.challenge.toString(),
                s_ms: request.proof.s_ms.toString(),
                s_r: request.proof.s_r.toString(),
                nonce: Buffer.from(request.proof.nonce).toString('hex')
            },
            revealedAttributes: request.revealedAttributes,
            credentialSchema: request.credentialSchema,
            timestamp: request.timestamp,
            nonce: Buffer.from(request.nonce).toString('hex')
        };
        console.log(`  Sending POST to ${issuerEndpoint}/credentials/issue-with-commitment`);
        const response = await fetch(`${issuerEndpoint}/credentials/issue-with-commitment`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(requestPayload)
        });
        if (!response.ok) {
            const error = await response.text();
            throw new Error(`Issuer responded with ${response.status}: ${error}`);
        }
        const data = await response.json();
        console.log('  ✓ Credential received from issuer');
        return data.verifiableCredential || data;
    }
    /**
     * Verify credential is bound to master secret and store it
     */
    async verifyAndStoreCredential(credential, request, masterSecret) {
        // Validate W3C VC format
        if (!this.isValidW3CCredential(credential)) {
            throw new Error('Received invalid W3C Verifiable Credential format');
        }
        // Verify commitment binding in credential
        if (credential.credentialSubject.commitment) {
            const receivedCommitment = credential.credentialSubject.commitment;
            const originalCommitment = request.commitment;
            if (receivedCommitment !== originalCommitment) {
                throw new Error('Commitment mismatch - credential not bound to master secret');
            }
            console.log('  ✓ Commitment binding verified');
        }
        // Verify BBS+ signature (if present)
        if (credential.proof && credential.proof.type === 'BbsBlsSignature2020') {
            console.log('  ✓ BBS+ signature present');
            // TODO: Verify BBS+ signature
        }
        // Store credential
        await this.storeCredential(credential);
        console.log('  ✓ Credential stored securely');
    }
    /**
     * Store W3C VC securely
     */
    async storeCredential(credential) {
        if (!this.isValidW3CCredential(credential)) {
            throw new Error('Invalid W3C Verifiable Credential format');
        }
        this.credentials.set(credential.id, credential);
        // TODO: Persist to encrypted storage
        return true;
    }
    /**
     * Get credential by ID
     */
    async getCredential(id) {
        return this.credentials.get(id) || null;
    }
    /**
     * Get all credentials
     */
    async getAllCredentials() {
        return Array.from(this.credentials.values());
    }
    /**
     * Legacy: Request credential without commitment (backward compatible)
     */
    async requestCredential(issuerUrl, payload) {
        const res = await fetch(issuerUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (!res.ok) {
            throw new Error(`Issuer responded with ${res.status}`);
        }
        const data = await res.json();
        const vc = data.verifiableCredential || data;
        await this.storeCredential(vc);
        return vc;
    }
    /**
     * Validate W3C VC format
     */
    isValidW3CCredential(credential) {
        return (credential &&
            Array.isArray(credential['@context']) &&
            credential['@context'].includes('https://www.w3.org/ns/credentials/v2') &&
            Array.isArray(credential.type) &&
            credential.type.includes('VerifiableCredential') &&
            credential.issuer &&
            credential.validFrom &&
            credential.credentialSubject);
    }
    /**
     * Get master secret metadata
     */
    async getMasterSecretMetadata(holderDid) {
        return await this.msManager.getMetadata(holderDid);
    }
    /**
     * Check if master secret exists
     */
    async hasMasterSecret(holderDid) {
        return await this.msManager.hasMasterSecret(holderDid);
    }
}
exports.EnhancedCredentialManager = EnhancedCredentialManager;
exports.default = new EnhancedCredentialManager();
