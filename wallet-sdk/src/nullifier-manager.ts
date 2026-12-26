/**
 * Nullifier Manager for HALP Authentication
 * 
 * A permanent nullifier is a STATIC per-domain identifier that enables revocation: the same user
 * authenticating to the same domain always produces the same nullifier, so the verifier can ban it.
 * A daily nullifier (docs/daily-ids.md) is the same inside one UTC day and new on the next day.
 * 
 *   permanent  Nf     = Poseidon(MasterSecret, PoseidonHash.domainHash(domain))
 *   daily      Nf_day = Poseidon(MasterSecret, PoseidonHash.contextHash(domain, day))
 * 
 * These are the values the login uses and the circuit proves. (Until 2026-12-26 this module hashed
 * the domain with PoseidonHash.hashString, which leaves domains of 31 bytes or less unhashed and does
 * not canonicalize, so its result was not the login's Nf. No login ever used it.)
 * 
 * NOTE: sessionNonce is intentionally EXCLUDED from the nullifier hash.
 * Replay protection is handled separately by including sessionNonce as
 * a public input in the SNARK circuit (baked into the Groth16 proof).
 */

import { FieldOperations } from './crypto-utils';
import { canonicalizeDomain } from './domain';
import PoseidonHash from './poseidon-hash';

export interface NullifierData {
  /** The computed nullifier (hex encoded) */
  nullifier: string;
  /** Raw nullifier as bigint */
  nullifierRaw: bigint;
  /** Domain used (canonical form) */
  domain: string;
  /** The UTC day of a daily nullifier; absent for a permanent one */
  day?: number;
}

/**
 * Nullifier Manager
 * Handles nullifier derivation for authentication sessions
 */
export class NullifierManager {
  /**
   * Derive the permanent nullifier for a domain
   * 
   * The nullifier is deterministically computed from:
   * - Master Secret: The user's long-lived secret
   * - Domain: Service domain being authenticated to
   * 
   * Formula: Nf = Poseidon(masterSecret, domainHash(domain))
   * 
   * This produces a STATIC nullifier per (user, domain) pair, enabling:
   * - Revocation: The verifier can ban a specific Nf (its domain's ban list)
   * - Double-use detection: Same Nf means same user on same domain
   * 
   * Replay protection is NOT done here — it is handled by the sessionNonce
   * being a public input in the SNARK circuit.
   * 
   * @param masterSecret - User's master secret (bigint)
   * @param domain - Service domain identifier
   * @returns NullifierData containing the nullifier
   */
  static deriveNullifier(
    masterSecret: bigint,
    domain: string
  ): NullifierData {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         NULLIFIER DERIVATION (Static Per-Domain)        │');
    console.log('└─────────────────────────────────────────────────────────┘\n');
    
    console.log('Purpose: Create a static, domain-scoped identifier for revocation');
    console.log('Property: Same user + same domain = same nullifier every time\n');
    
    const canonical = canonicalizeDomain(domain);
    console.log('Step 1: Hash the canonical domain (PoseidonHash.domainHash)');
    console.log(`  Domain: ${canonical}`);
    const domainField = PoseidonHash.domainHash(canonical);

    console.log('\nStep 2: Nf = Poseidon(masterSecret, domainHash); no sessionNonce (replay protection is separate)');
    console.log('  MasterSecret: [REDACTED] [PRIVATE]');
    const nullifierRaw = PoseidonHash.deriveNullifier(masterSecret, domainField);
    const nullifier = PoseidonHash.toHex(nullifierRaw);
    console.log(`  ✓ Nullifier (hex): ${nullifier.substring(0, 32)}...\n`);

    return { nullifier, nullifierRaw, domain: canonical };
  }

  /**
   * Derive the daily nullifier: Nf_day = Poseidon(masterSecret, contextHash(domain, day)).
   * 
   * @param day - whole UTC days since 1970-01-01 (utcDay). A wallet takes it from loginTarget,
   *   which checks it against the wallet's own clock.
   */
  static deriveDailyNullifier(masterSecret: bigint, domain: string, day: number): NullifierData {
    const canonical = canonicalizeDomain(domain);
    const nullifierRaw = PoseidonHash.deriveNullifier(masterSecret, PoseidonHash.contextHash(canonical, day));
    return { nullifier: PoseidonHash.toHex(nullifierRaw), nullifierRaw, domain: canonical, day };
  }
  
  /**
   * Generate a fresh session nonce
   * 
   * The session nonce is used for:
   * 1. Pseudonym derivation: P = Poseidon(ms, nonce, domainHash) — makes pseudonyms unlinkable
   * 2. Replay protection: Included as a SNARK public input (baked into Groth16 proof)
   * 
   * It is NOT used in the nullifier hash.
   * 
   * @returns Random session nonce in BLS12-381 scalar field
   */
  static generateSessionNonce(): bigint {
    console.log('\n[Nullifier] Generating fresh session nonce...');
    const nonce = FieldOperations.randomScalar();
    console.log('  ✓ Nonce generated: [REDACTED]'); // never print any part of a nonce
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
  static verifyNullifier(
    masterSecret: bigint,
    domain: string,
    expectedNullifier: string
  ): boolean {
    const computed = this.deriveNullifier(masterSecret, domain);
    return computed.nullifier === expectedNullifier;
  }
}

export default NullifierManager;
