"use strict";
/**
 * Nullifier Manager for HALP Authentication
 *
 * Nullifiers are STATIC per-domain identifiers that enable revocation.
 * The same user authenticating to the same domain always produces the
 * same nullifier, allowing the verifier to ban/revoke specific users
 * via the Indexed Merkle Tree.
 *
 * Nullifier = Poseidon(MasterSecret, DomainHash)
 *
 * NOTE: sessionNonce is intentionally EXCLUDED from the nullifier hash.
 * Replay protection is handled separately by including sessionNonce as
 * a public input in the SNARK circuit (baked into the Groth16 proof).
 */
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.NullifierManager = void 0;
const crypto_utils_1 = require("./crypto-utils");
const poseidon_hash_1 = __importDefault(require("./poseidon-hash"));
/**
 * Nullifier Manager
 * Handles nullifier derivation for authentication sessions
 */
class NullifierManager {
    /**
     * Derive a nullifier for a domain
     *
     * The nullifier is deterministically computed from:
     * - Master Secret: The user's long-lived secret
     * - Domain: Service domain being authenticated to
     *
     * Formula: Nf = Poseidon(masterSecret, H(domain))
     *
     * This produces a STATIC nullifier per (user, domain) pair, enabling:
     * - Revocation: The verifier can ban a specific Nf in the Merkle Tree
     * - Double-use detection: Same Nf means same user on same domain
     *
     * Replay protection is NOT done here — it is handled by the sessionNonce
     * being a public input in the SNARK circuit.
     *
     * @param masterSecret - User's master secret (bigint)
     * @param domain - Service domain identifier
     * @returns NullifierData containing the nullifier
     */
    static deriveNullifier(masterSecret, domain) {
        console.log('\n┌─────────────────────────────────────────────────────────┐');
        console.log('│         NULLIFIER DERIVATION (Static Per-Domain)        │');
        console.log('└─────────────────────────────────────────────────────────┘\n');
        console.log('Purpose: Create a static, domain-scoped identifier for revocation');
        console.log('Property: Same user + same domain = same nullifier every time\n');
        // Hash domain to field element
        console.log('Step 1: Encode domain to field element');
        console.log(`  Domain: ${domain}`);
        const domainField = poseidon_hash_1.default.hashString(domain);
        console.log(`  H(domain): ${domainField.toString().substring(0, 30)}...`);
        // Master secret is already in field
        console.log('\nStep 2: Master secret (already in field)');
        // Never print any part of it: at the 128-bit bound a 20-digit prefix is ~66 bits.
        console.log(`  MasterSecret: [REDACTED] (${masterSecret.toString(2).length} bits) [PRIVATE]`);
        // Compute nullifier using Poseidon hash — NO sessionNonce!
        console.log('\nStep 3: Compute nullifier');
        console.log('  Formula: Nf = Poseidon(masterSecret, H(domain))');
        console.log('  NOTE: sessionNonce is NOT part of this hash (replay protection is separate)');
        const nullifierRaw = poseidon_hash_1.default.deriveNullifier(masterSecret, domainField);
        const nullifier = poseidon_hash_1.default.toHex(nullifierRaw);
        console.log(`  ✓ Nullifier computed`);
        console.log(`  Nullifier (hex): ${nullifier.substring(0, 32)}...`);
        console.log('\n─────────────────────────────────────────────────────────');
        console.log('✅ NULLIFIER DERIVED (Static Per-Domain)');
        console.log(`   Length: 32 bytes (256 bits)`);
        console.log(`   Uniqueness: Deterministic per (masterSecret, domain) pair`);
        console.log(`   Revocation: Verifier can ban this Nf in the Indexed Merkle Tree`);
        console.log('─────────────────────────────────────────────────────────\n');
        return {
            nullifier,
            nullifierRaw,
            domain
        };
    }
    /**
     * Generate a fresh session nonce
     *
     * The session nonce is used for:
     * 1. Pseudonym derivation: P = Poseidon(ms, nonce, domain) — makes pseudonyms unlinkable
     * 2. Replay protection: Included as a SNARK public input (baked into Groth16 proof)
     *
     * It is NOT used in the nullifier hash.
     *
     * @returns Random session nonce in BLS12-381 scalar field
     */
    static generateSessionNonce() {
        console.log('\n[Nullifier] Generating fresh session nonce...');
        const nonce = crypto_utils_1.FieldOperations.randomScalar();
        console.log(`  ✓ Nonce generated: ${nonce.toString().substring(0, 25)}...`);
        console.log(`  Usage: Pseudonym derivation + SNARK public input (NOT in nullifier)`);
        return nonce;
    }
    /**
     * Verify nullifier computation (for testing)
     *
     * @param masterSecret - Master secret
     * @param domain - Domain
     * @param expectedNullifier - Expected nullifier hex
     * @returns True if nullifier matches
     */
    static verifyNullifier(masterSecret, domain, expectedNullifier) {
        const computed = this.deriveNullifier(masterSecret, domain);
        return computed.nullifier === expectedNullifier;
    }
}
exports.NullifierManager = NullifierManager;
exports.default = NullifierManager;
