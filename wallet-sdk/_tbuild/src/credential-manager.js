"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CredentialManager = void 0;
class CredentialManager {
    async storeCredential(credential) {
        // TODO: persist credential securely in wallet storage
        return true;
    }
    async getCredential(id) {
        // TODOhttps://www.w3.org/TR/vc-data-model-2.0/#json-ld
        return null;
    }
    async requestCredential(issuerUrl, payload) {
        // Request a credential from an issuer endpoint and store it locally (stub)
        const res = await fetch(issuerUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payload),
        });
        if (!res.ok) {
            throw new Error(`Issuer responded with ${res.status}`);
        }
        const data = await res.json();
        // storeCredential is a stub — in a real wallet you'd persist securely
        await this.storeCredential(data);
        return data;
    }
}
exports.CredentialManager = CredentialManager;
exports.default = new CredentialManager();
