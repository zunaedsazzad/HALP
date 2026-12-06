"use strict";
/**
 * Poseidon Hash Utility for HALP Verifier Service
 *
 * This is a minimal Poseidon hash implementation for the verifier service,
 * using the same circomlibjs library as the wallet-sdk to ensure
 * byte-identical hash output for BBS+ proof fingerprint verification.
 *
 * CRITICAL: The hashBytes() function MUST produce identical output to
 * wallet-sdk/src/poseidon-hash.ts:hashBytes() for the same input.
 * Both implementations use the same algorithm:
 *   1. Split into 31-byte chunks
 *   2. Convert each chunk to a BLS12-381 scalar (big-endian, mod p)
 *   3. Iteratively hash in batches of 15 using Poseidon
 *   4. Fold results until a single field element remains
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.PoseidonHash = void 0;
// @ts-ignore - circomlibjs has no type declarations
const circomlibjs_1 = require("circomlibjs");
// BLS12-381 Fr field modulus (must match wallet-sdk's FieldOperations.FIELD_MODULUS)
const FIELD_MODULUS = BigInt('0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001');
/**
 * Poseidon Hash Functions for the Verifier Service
 *
 * Used to re-derive the BBS+ proof fingerprint during verification.
 * The verifier hashes the received BBS+ proof bytes and checks
 * the result matches the bbsFingerprint in the SNARK public inputs.
 */
class PoseidonHash {
    /**
     * Ensure Poseidon is initialized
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
        const result = this.poseidon(inputs.map((i) => F.e(i)));
        return F.toObject(result);
    }
    /**
     * Hash arbitrary byte data into a single Poseidon field element.
     *
     * MUST be byte-identical to wallet-sdk's PoseidonHash.hashBytes().
     * Splits data into 31-byte chunks, converts to field elements,
     * then iteratively hashes in batches of 15.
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
            // bytesToScalar: big-endian bytes → BigInt mod FIELD_MODULUS
            const scalar = BigInt('0x' + Buffer.from(padded).toString('hex')) % FIELD_MODULUS;
            elements.push(scalar);
        }
        // Iteratively hash in batches of up to 15 elements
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
     * Convert field element to hex string (32 bytes, zero-padded)
     */
    static toHex(value) {
        const hex = value.toString(16).padStart(64, '0');
        return hex;
    }
}
exports.PoseidonHash = PoseidonHash;
PoseidonHash.poseidon = null;
PoseidonHash.initialized = false;
PoseidonHash.initPromise = null;
exports.default = PoseidonHash;
