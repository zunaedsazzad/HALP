"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.DidManager = void 0;
const key_manager_1 = __importDefault(require("./key-manager"));
class DidManager {
    constructor() {
        this.store = new Map();
        this.defaultDid = null;
        this.didToKeyId = new Map();
    }
    async createDid(idHint) {
        console.log('\n[DID Manager] Creating new DID...');
        console.log('ID hint:', idHint || 'none');
        const { id, publicKeyPem } = await key_manager_1.default.generateKeyPair(idHint);
        const did = `did:local:${id}`;
        console.log('Generated DID:', did);
        const vmId = `${did}#key-1`;
        const doc = {
            '@context': 'https://www.w3.org/ns/did/v1',
            id: did,
            verificationMethod: [
                {
                    id: vmId,
                    type: 'RsaVerificationKey2018',
                    controller: did,
                    publicKeyPem,
                },
            ],
            assertionMethod: [vmId],
        };
        this.store.set(did, doc);
        // remember which key id corresponds to this DID
        this.didToKeyId.set(did, id);
        if (!this.defaultDid) {
            this.defaultDid = did;
            console.log('✓ Set as default DID');
        }
        console.log('✓ DID document created and stored');
        return { did, doc };
    }
    async resolve(did) {
        console.log('[DID Manager] Resolving DID:', did);
        const doc = this.store.get(did) ?? null;
        if (doc) {
            console.log('✓ DID document found');
        }
        else {
            console.log('⚠ DID document not found');
        }
        return doc;
    }
    async getPrivateKeyForDid(did) {
        const keyId = this.didToKeyId.get(did);
        if (!keyId)
            return null;
        return await key_manager_1.default.getPrivateKey(keyId);
    }
    async getOrCreateDefaultDid() {
        if (process.env.ISSUER_DID) {
            const set = this.store.get(process.env.ISSUER_DID);
            if (set)
                return { did: process.env.ISSUER_DID, doc: set };
            // if env-specified DID exists but not in store, return a minimal doc placeholder
            return { did: process.env.ISSUER_DID, doc: { id: process.env.ISSUER_DID } };
        }
        if (this.defaultDid) {
            const doc = this.store.get(this.defaultDid);
            return { did: this.defaultDid, doc };
        }
        return await this.createDid('issuer');
    }
}
exports.DidManager = DidManager;
exports.default = new DidManager();
