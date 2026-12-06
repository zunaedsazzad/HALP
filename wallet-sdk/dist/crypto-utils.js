"use strict";
/**
 * Cryptographic Utilities
 * Provides low-level cryptographic primitives for commitment schemes
 *
 * NOTE: FieldOperations now uses BN254 Fr (the scalar field for Groth16 / Baby JubJub).
 * BLS12-381 G1 operations are retained for BBS+ signature key management but are
 * NOT used for Pedersen commitments (those now use Baby JubJub via babyjub-commitment.ts).
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.CryptoUtils = exports.HashOperations = exports.G1Operations = exports.FieldOperations = void 0;
const bls12_381_js_1 = require("@noble/curves/bls12-381.js");
const sha2_js_1 = require("@noble/hashes/sha2.js");
const crypto_1 = require("crypto");
// BLS12-381 G1 point operations (used only for BBS+ key management, not commitments)
const G1 = bls12_381_js_1.bls12_381.G1;
const G1Point = G1.Point;
/**
 * Field Operations (BN254 scalar field)
 *
 * The master secret and all commitment-related scalars live in this field
 * because Baby JubJub is embedded in BN254 and the Groth16 circuit runs on BN254.
 */
class FieldOperations {
    /**
     * Generate a random scalar in the field Fr
     */
    static randomScalar() {
        const bytes = (0, crypto_1.randomBytes)(32);
        const scalar = BigInt('0x' + bytes.toString('hex'));
        return scalar % this.FIELD_MODULUS;
    }
    /**
     * Generate a random master secret, uniform on [0, 2^MS_BITS).
     *
     * Masking is exact — unlike a modular reduction, it introduces no bias.
     * See MS_BITS for why the bound is required.
     */
    static randomMasterSecret() {
        const bytes = (0, crypto_1.randomBytes)(32);
        const scalar = BigInt('0x' + bytes.toString('hex'));
        return scalar & (this.MS_BOUND - 1n);
    }
    /** True iff `ms` is a valid master secret at the current bound. */
    static isValidMasterSecret(ms) {
        return ms >= 0n && ms < this.MS_BOUND;
    }
    /**
     * Throw unless `ms` is in range. Used at every boundary where a secret enters the
     * system from storage or the wire — an out-of-range value would otherwise surface
     * much later, as an unexplained Leg C failure.
     */
    static assertMasterSecret(ms, where) {
        if (!this.isValidMasterSecret(ms)) {
            throw new Error(`${where}: master secret must satisfy 0 <= ms < 2^${this.MS_BITS} ` +
                `(got a ${ms.toString(2).length}-bit value). Secrets generated before the ` +
                `${this.MS_BITS}-bit bound was introduced are not valid; regenerate.`);
        }
    }
    /** Reduce a Poseidon nullifier to the 252-bit value the circuit constrains. */
    static maskNullifier(nullifier) {
        return nullifier & this.NULLIFIER_MASK;
    }
    /**
     * Convert bigint to bytes (big-endian, 32 bytes)
     */
    static scalarToBytes(scalar) {
        const hex = scalar.toString(16).padStart(64, '0');
        return Uint8Array.from(Buffer.from(hex, 'hex'));
    }
    /**
     * Convert bytes to bigint
     */
    static bytesToScalar(bytes) {
        return BigInt('0x' + Buffer.from(bytes).toString('hex')) % this.FIELD_MODULUS;
    }
    /**
     * Modular addition
     */
    static addMod(a, b) {
        return (a + b) % this.FIELD_MODULUS;
    }
    /**
     * Modular multiplication
     */
    static mulMod(a, b) {
        return (a * b) % this.FIELD_MODULUS;
    }
}
exports.FieldOperations = FieldOperations;
// Field modulus for BN254 Fr (scalar field) — used by Baby JubJub and Groth16
FieldOperations.FIELD_MODULUS = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');
/**
 * Bit length of the master secret: ms < 2^128.
 *
 * This is the parameter `t` of Leg C (crossgroup-bounded.ts, PARAMS_DEFAULT). Bounding
 * `ms` well below both group orders is what lets a single Schnorr response z = k + c·ms
 * be well-defined in BLS12-381 (r ≈ 2^254.86) and Baby JubJub (ℓ ≈ 2^250.60) at once,
 * which replaces the 250 per-bit OR-proofs of the earlier construction — the difference
 * between ~13.7 s / 97.8 KiB and ~12 ms / 844 B. See crossgroup-bounded.ts for the
 * no-wrap, extraction and soundness conditions the value has to satisfy.
 *
 * 128 bits costs nothing at the security level the system actually provides: BLS12-381
 * gives ~126-bit security, and every use of `ms` here is either inside a perfectly
 * hiding Pedersen commitment (C_bj, P_bls) or under a hash (Poseidon pseudonym and
 * nullifier, 2^128 preimage resistance).
 *
 * The one thing that would break that argument is publishing `ms` as a raw discrete-log
 * exponent: Pollard kangaroo recovers a 128-bit exponent from ms·G in ~2^64 operations.
 * master-secret-manager.ts therefore derives a full-width key for its pseudonyms rather
 * than exponentiating by `ms` directly. Keep it that way.
 *
 * halp-auth.circom range-checks masterSecret with Num2Bits(129), so the circuit and this
 * bound agree; a witness ≥ 2^129 is rejected there rather than aliasing mod ℓ_bj.
 */
FieldOperations.MS_BITS = 128;
FieldOperations.MS_BOUND = 1n << 128n;
/**
 * Bit width of the nullifier.
 *
 * halp-auth.circom's NonMembershipProof orders nullifiers with circomlib's
 * LessThan(252), which is only sound for inputs < 2^252 (and circomlib asserts n <= 252,
 * so a wider comparator is not available). Poseidon outputs are uniform on [0, r) with
 * r ≈ 2^253.5, so the raw hash overflows the comparator ~67% of the time. The circuit
 * therefore constrains the public nullifier to the low 252 bits of the hash, and every
 * TypeScript derivation must apply the identical mask.
 */
FieldOperations.NULLIFIER_BITS = 252;
FieldOperations.NULLIFIER_MASK = (1n << 252n) - 1n;
/**
 * G1 Point Operations (BLS12-381)
 */
class G1Operations {
    /**
     * Get the G1 generator point
     */
    static getGenerator() {
        return G1Point.BASE;
    }
    /**
     * Scalar multiplication: point * scalar
     */
    static multiply(point, scalar) {
        return point.multiply(scalar);
    }
    /**
     * Point addition
     */
    static add(point1, point2) {
        return point1.add(point2);
    }
    /**
     * Point negation
     */
    static negate(point) {
        return point.negate();
    }
    /**
     * Serialize G1 point to hex string
     */
    static serialize(point) {
        const hex = point.toHex(true); // Compressed
        return Uint8Array.from(Buffer.from(hex, 'hex'));
    }
    /**
     * Deserialize G1 point from bytes or hex string
     */
    static deserialize(bytes) {
        const hex = typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('hex');
        return G1Point.fromHex(hex);
    }
    /**
     * Hash arbitrary data to a G1 point (hash-to-curve)
     */
    static hashToCurve(data) {
        const dataBytes = typeof data === 'string' ? Buffer.from(data, 'utf-8') : data;
        return bls12_381_js_1.bls12_381.G1.hashToCurve(dataBytes, {
            DST: 'BBS_COMMITMENT_HALP_V1',
        });
    }
    /**
     * Derive the full-width scalar used as the exponent of a published pseudonym.
     *
     * `ms` itself must NEVER be used here. A pseudonym is a group element handed to a
     * relying party in the clear, and Pollard's kangaroo recovers an exponent known to
     * lie in a 2^t interval in ~2^(t/2) operations — 2^64 at the 128-bit bound this
     * system uses for `ms`. Hashing first restores a uniform exponent over the whole
     * scalar field, so recovering it costs ~2^126 as intended.
     *
     * Binding the context into the hash also gives each context its OWN exponent. A single
     * shared exponent is not an outright break on BLS12-381 — deciding whether
     * Nym_i = ms·H2C(ctx_i) share an exponent is the co-DDH problem, hard in a Type-3
     * pairing with no efficient G1→G2 map — but it makes cross-context unlinkability rest
     * on that assumption, and it makes every pseudonym of a holder confirmable at once
     * from a single G2 witness of the exponent. Independent per-context exponents leave no
     * algebraic relation to decide at all.
     *
     * 48 bytes of SHA-256 output are reduced mod r, so the bias is < 2^-128.
     */
    static deriveNymKey(masterSecret, context) {
        FieldOperations.assertMasterSecret(masterSecret, 'G1Operations.deriveNymKey');
        const ms32 = Buffer.from(masterSecret.toString(16).padStart(64, '0'), 'hex');
        const ctx = Buffer.from(context, 'utf-8');
        const label = Buffer.from('HALP_NYM_KEY_V1', 'utf-8');
        // Two blocks of SHA-256 → 64 bytes, truncated to 48 for a wide, unbiased reduction.
        const h0 = (0, sha2_js_1.sha256)(Buffer.concat([label, Buffer.from([0]), ms32, ctx]));
        const h1 = (0, sha2_js_1.sha256)(Buffer.concat([label, Buffer.from([1]), ms32, ctx]));
        const wide = BigInt('0x' + Buffer.concat([Buffer.from(h0), Buffer.from(h1)]).subarray(0, 48).toString('hex'));
        const r = bls12_381_js_1.bls12_381.fields.Fr.ORDER;
        const k = wide % r;
        return k === 0n ? 1n : k; // measure-zero, but a zero exponent must never be published
    }
    /**
     * Pseudonym for a context: Nym_ctx = deriveNymKey(ms, ctx) · H2C("BBS_PSEUDONYM_"+ctx).
     * Deterministic in (ms, context) — that is what makes it a pseudonym — but unlinkable
     * across contexts. Pass context = '' for the holder's base pseudonym.
     */
    static derivePseudonym(masterSecret, context) {
        const k = G1Operations.deriveNymKey(masterSecret, context);
        const base = context === '' ? G1Point.BASE : G1Operations.hashToCurve(`BBS_PSEUDONYM_${context}`);
        return base.multiply(k);
    }
}
exports.G1Operations = G1Operations;
/**
 * Hash Functions for Fiat-Shamir Transform
 */
class HashOperations {
    /**
     * Compute challenge for zero-knowledge proofs using Fiat-Shamir
     */
    static computeChallenge(commitment, T, context, nonce) {
        const parts = [
            Buffer.from('BBS_COMMITMENT_CHALLENGE_V1', 'utf-8'),
            Buffer.from(commitment),
            Buffer.from(T),
            Buffer.from(context),
            Buffer.from(nonce)
        ];
        const combined = Buffer.concat(parts);
        const digest = (0, sha2_js_1.sha256)(combined);
        return FieldOperations.bytesToScalar(digest);
    }
    /**
     * Hash data to create context string
     */
    static createContext(did, schemaId, nonce) {
        const parts = [
            Buffer.from(did, 'utf-8'),
            Buffer.from(schemaId, 'utf-8'),
            Buffer.from(nonce)
        ];
        const combined = Buffer.concat(parts);
        return (0, sha2_js_1.sha256)(combined);
    }
    /**
     * Encode attribute to field element
     */
    static encodeAttribute(value) {
        let dataBytes;
        if (typeof value === 'string') {
            // Hash string to field element
            const hash = (0, sha2_js_1.sha256)(Buffer.from(value, 'utf-8'));
            dataBytes = hash;
        }
        else if (typeof value === 'number') {
            // Convert number to bigint
            return BigInt(Math.floor(value)) % FieldOperations.FIELD_MODULUS;
        }
        else if (typeof value === 'boolean') {
            // Boolean: 1 for true, 0 for false
            return BigInt(value ? 1 : 0);
        }
        else {
            throw new Error(`Unsupported attribute type: ${typeof value}`);
        }
        return FieldOperations.bytesToScalar(dataBytes);
    }
}
exports.HashOperations = HashOperations;
/**
 * Utility functions
 */
class CryptoUtils {
    /**
     * Generate cryptographically secure random bytes
     */
    static randomBytes(length) {
        return (0, crypto_1.randomBytes)(length);
    }
    /**
     * Convert hex string to Uint8Array
     */
    static hexToBytes(hex) {
        return Uint8Array.from(Buffer.from(hex, 'hex'));
    }
    /**
     * Convert Uint8Array to hex string
     */
    static bytesToHex(bytes) {
        return Buffer.from(bytes).toString('hex');
    }
    /**
     * Constant-time comparison
     */
    static constantTimeEqual(a, b) {
        if (a.length !== b.length)
            return false;
        let result = 0;
        for (let i = 0; i < a.length; i++) {
            result |= a[i] ^ b[i];
        }
        return result === 0;
    }
}
exports.CryptoUtils = CryptoUtils;
