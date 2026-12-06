"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CredentialManager = void 0;
class CredentialManager {
    constructor() {
        this.credentials = new Map();
    }
    async storeCredential(credential) {
        // Store W3C VC securely in wallet storage
        if (!this.isValidW3CCredential(credential)) {
            throw new Error('Invalid W3C Verifiable Credential format');
        }
        this.credentials.set(credential.id, credential);
        // TODO: persist to encrypted storage
        return true;
    }
    async getCredential(id) {
        return this.credentials.get(id) || null;
    }
    async getAllCredentials() {
        return Array.from(this.credentials.values());
    }
    async requestCredential(issuerUrl, payload) {
        // Request a W3C Verifiable Credential from an issuer endpoint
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
        // Validate and store the W3C VC
        await this.storeCredential(vc);
        return vc;
    }
    isValidW3CCredential(credential) {
        // Basic W3C VC v2.0 validation
        return (credential &&
            Array.isArray(credential['@context']) &&
            credential['@context'].includes('https://www.w3.org/ns/credentials/v2') &&
            Array.isArray(credential.type) &&
            credential.type.includes('VerifiableCredential') &&
            credential.issuer &&
            credential.validFrom &&
            credential.credentialSubject);
    }
}
exports.CredentialManager = CredentialManager;
exports.default = new CredentialManager();
