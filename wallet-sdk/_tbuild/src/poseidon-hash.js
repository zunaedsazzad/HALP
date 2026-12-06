"use strict";
/**
 * Poseidon Hash Implementation for HALP Authentication
 *
 * Uses circomlibjs to ensure exact compatibility with circomlib circuits.
 * This is critical for ZK-SNARK proof generation.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.PoseidonHash = void 0;
const crypto_utils_1 = require("./crypto-utils");
// @ts-ignore - circomlibjs has no type declarations
const circomlibjs_1 = require("circomlibjs");
// Cached Poseidon instance
let poseidonInstance = null;
/**
 * Initialize Poseidon hash function from circomlibjs
 */
async function getPoseidon() {
    if (!poseidonInstance) {
        poseidonInstance = await (0, circomlibjs_1.buildPoseidon)();
    }
    return poseidonInstance;
}
/**
 * Poseidon Hash Functions
 * Uses circomlibjs for exact circuit compatibility
 */
class PoseidonHash {
    /**
     * Ensure Poseidon is initialized (call this before using hash functions)
     */
    static async init() {
        if (this.initialized)
            return;
        if (!this.initPromise) {
            this.initPromise = (async () => {
                this.poseidon = await (0, circomlibjs_1.buildPoseidon)();
                this.initialized = true;
            })();
        }
        await this.initPromise;
    }
    /**
     * Get or initialize Poseidon
     */
    static async getPoseidon() {
        if (!this.initialized) {
            await this.init();
        }
        return this.poseidon;
    }
    /**
     * Hash two field elements (synchronous - requires prior init)
     * H(a, b) - most common usage
     */
    static hash2(a, b) {
        if (!this.poseidon) {
            throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
        }
        const F = this.poseidon.F;
        const result = this.poseidon([F.e(a), F.e(b)]);
        return F.toObject(result);
    }
    /**
     * Derive the static per-domain nullifier: Nf = Poseidon(ms, domainHash) mod 2^252.
     *
     * MUST be the single source of truth for nullifier derivation — halp-auth.circom
     * constrains the public `nullifier` signal to the low 252 bits of the Poseidon output
     * (see the Num2Bits_strict mask there), because the indexed-tree ordering uses
     * circomlib's LessThan(252), which is unsound for wider inputs. A caller that uses a
     * raw hash2() here will produce a witness the circuit rejects.
     */
    static deriveNullifier(masterSecret, domainHash) {
        return crypto_utils_1.FieldOperations.maskNullifier(this.hash2(masterSecret, domainHash));
    }
    /**
     * Hash three field elements (synchronous - requires prior init)
     * H(a, b, c)
     */
    static hash3(a, b, c) {
        if (!this.poseidon) {
            throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
        }
        const F = this.poseidon.F;
        const result = this.poseidon([F.e(a), F.e(b), F.e(c)]);
        return F.toObject(result);
    }
    /**
     * Async version of hash2 (auto-initializes)
     */
    static async hash2Async(a, b) {
        const poseidon = await this.getPoseidon();
        const F = poseidon.F;
        const result = poseidon([F.e(a), F.e(b)]);
        return F.toObject(result);
    }
    /**
     * Async version of hash3 (auto-initializes)
     */
    static async hash3Async(a, b, c) {
        const poseidon = await this.getPoseidon();
        const F = poseidon.F;
        const result = poseidon([F.e(a), F.e(b), F.e(c)]);
        return F.toObject(result);
    }
    /**
     * Hash variable number of field elements
     */
    static hashMany(inputs) {
        if (!this.poseidon) {
            throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
        }
        if (inputs.length === 0) {
            return 0n;
        }
        const F = this.poseidon.F;
        const result = this.poseidon(inputs.map(i => F.e(i)));
        return F.toObject(result);
    }
    /**
     * Async version of hashMany (auto-initializes)
     */
    static async hashManyAsync(inputs) {
        const poseidon = await this.getPoseidon();
        if (inputs.length === 0) {
            return 0n;
        }
        const F = poseidon.F;
        const result = poseidon(inputs.map(i => F.e(i)));
        return F.toObject(result);
    }
    /**
     * Hash arbitrary byte data into a single Poseidon field element.
     *
     * Splits data into 31-byte chunks (fitting BN128/BLS12-381 field),
     * then iteratively hashes in batches of up to 15 elements
     * (Merkle-Damgård style) until a single field element remains.
     *
     * This is used for the BBS+ proof fingerprint binding — the same
     * function must be used by both the wallet (proof generation) and
     * the verifier (proof verification) to produce matching fingerprints.
     */
    static hashBytes(data) {
        if (!this.poseidon) {
            throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
        }
        if (data.length === 0) {
            return 0n;
        }
        // Split bytes into 31-byte chunks (to fit in field element without overflow)
        let elements = [];
        for (let i = 0; i < data.length; i += 31) {
            const chunk = data.slice(i, Math.min(i + 31, data.length));
            const padded = new Uint8Array(32);
            padded.set(chunk, 0);
            elements.push(crypto_utils_1.FieldOperations.bytesToScalar(padded));
        }
        // Iteratively hash in batches of up to 15 elements
        // (circomlibjs Poseidon supports up to 16 inputs; we use 15 for safety)
        const BATCH_SIZE = 15;
        while (elements.length > 1) {
            const nextLevel = [];
            for (let i = 0; i < elements.length; i += BATCH_SIZE) {
                const batch = elements.slice(i, Math.min(i + BATCH_SIZE, elements.length));
                if (batch.length === 1) {
                    nextLevel.push(batch[0]);
                }
                else {
                    nextLevel.push(this.hashMany(batch));
                }
            }
            elements = nextLevel;
        }
        return elements[0];
    }
    /**
     * Hash a string to a field element
     */
    static hashString(str) {
        const bytes = Buffer.from(str, 'utf-8');
        return this.hashBytes(bytes);
    }
    /**
     * Async version of hashString
     */
    static async hashStringAsync(str) {
        await this.init();
        return this.hashString(str);
    }
    /**
     * Convert field element to hex string
     */
    static toHex(value) {
        return crypto_utils_1.CryptoUtils.bytesToHex(crypto_utils_1.FieldOperations.scalarToBytes(value));
    }
    /**
     * Convert hex string to field element
     */
    static fromHex(hex) {
        return crypto_utils_1.FieldOperations.bytesToScalar(crypto_utils_1.CryptoUtils.hexToBytes(hex));
    }
}
exports.PoseidonHash = PoseidonHash;
PoseidonHash.poseidon = null;
PoseidonHash.initialized = false;
PoseidonHash.initPromise = null;
exports.default = PoseidonHash;
