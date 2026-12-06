"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.KeyManager = void 0;
const crypto_1 = require("crypto");
class KeyManager {
    constructor() {
        this.store = new Map();
    }
    async generateKeyPair(idHint) {
        // Generate RSA key pair for RS256 signing (demo only). Use 2048 bits for example.
        const { publicKey, privateKey } = (0, crypto_1.generateKeyPairSync)('rsa', { modulusLength: 2048 });
        const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
        const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
        const id = idHint || `key-${Date.now()}`;
        this.store.set(id, { publicKeyPem, privateKeyPem });
        return { id, publicKeyPem, privateKeyPem };
    }
    async getPublicKey(id) {
        return this.store.get(id)?.publicKeyPem ?? null;
    }
    async getPrivateKey(id) {
        return this.store.get(id)?.privateKeyPem ?? null;
    }
}
exports.KeyManager = KeyManager;
exports.default = new KeyManager();
