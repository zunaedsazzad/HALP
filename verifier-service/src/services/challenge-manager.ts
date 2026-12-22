/**
 * Challenge Manager for HALP Verifier Service
 * 
 * Phase 1 of Authentication: Challenge Generation
 * 
 * The verifier generates a cryptographic challenge that:
 * 1. Is uniform below q, the BLS12-381 scalar field (rejection sampling, G-5), so it is a
 *    valid field element for the SNARK as well as for the Fiat–Shamir transcript
 * 2. Has a TTL to prevent stale challenge attacks
 * 3. Is bound to a specific service domain
 *
 * Bans are not part of the challenge: the ban list is consulted when the login is verified
 * (auth-checks.ts), so a ban takes effect at once and an unrelated ban disturbs no one.
 */

import { randomBytes } from 'crypto';
import { AppendLog, FieldOperations, MemoryLog, canonicalizeDomain } from 'wallet-sdk';
import { storeLog } from './stores';

/** Challenge store events (G-4): replaying them gives the outstanding challenges after a restart. */
export type ChallengeEvent = { t: 'issued'; challenge: AuthChallenge } | { t: 'consumed'; id: string };

/**
 * Uniform challenge in [0, q) by rejection sampling (G-5), q = the BLS12-381 scalar field, which
 * is the SNARK's field since the 2026-12 port off BN254. Masking to 255 bits makes the acceptance
 * rate q / 2^255 ≈ 0.91. (Before G-5 the code reduced 32 random bytes mod r_BLS = q, which is
 * biased; on BN254, ~58 % of those values did not even fit the SNARK's field.)
 */
export function sampleChallenge(rand: (n: number) => Buffer = randomBytes): bigint {
  for (let i = 0; i < 256; i++) {
    const b = rand(32);
    b[0] &= 0x7f; // keep 255 bits
    const x = BigInt('0x' + b.toString('hex'));
    if (x < SNARK_FIELD) return x;
  }
  throw new Error('sampleChallenge: RNG produced 256 consecutive rejections');
}

// Configuration
const CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const CIRCUIT_ID = 'halp-auth-v2'; // SNARK circuit identifier

export interface AuthChallenge {
  challengeId: string;
  challenge: string;
  domain: string;
  circuitId: string;
  createdAt: number;
  expiresAt: number;
}

export interface ChallengeRequest {
  domain: string;
  credentialType?: string;
}

/**
 * Challenge storage over an append-only event log (G-4): issued and consumed events are
 * written (fsync) before the caller proceeds, and replayed at construction, so a restart keeps
 * outstanding challenges and never revives a consumed one.
 */
class ChallengeStore {
  private challenges: Map<string, AuthChallenge> = new Map();
  private cleanupInterval: NodeJS.Timeout | null = null;
  
  constructor(private readonly log: AppendLog<ChallengeEvent> = new MemoryLog<ChallengeEvent>()) {
    const now = Date.now();
    for (const e of log.load()) {
      if (e.t === 'issued') this.challenges.set(e.challenge.challengeId, e.challenge);
      else this.challenges.delete(e.id);
    }
    for (const [id, c] of this.challenges) if (c.expiresAt < now) this.challenges.delete(id);

    // Periodic cleanup of expired challenges
    this.cleanupInterval = setInterval(() => this.cleanup(), 60 * 1000);
    this.cleanupInterval.unref(); // never keeps the process alive on its own
  }
  
  store(challenge: AuthChallenge): void {
    this.log.append({ t: 'issued', challenge });
    this.challenges.set(challenge.challengeId, challenge);
  }
  
  get(challengeId: string): AuthChallenge | undefined {
    return this.challenges.get(challengeId);
  }
  
  delete(challengeId: string): boolean {
    if (!this.challenges.has(challengeId)) return false;
    this.log.append({ t: 'consumed', id: challengeId }); // durable BEFORE the caller acts on it
    return this.challenges.delete(challengeId);
  }
  
  private cleanup(): void {
    const now = Date.now();
    for (const [id, challenge] of this.challenges) {
      if (challenge.expiresAt < now) {
        this.challenges.delete(id);
      }
    }
  }
  
  destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
    }
  }
}

/** q: a challenge must be an element of the SNARK's field. */
const SNARK_FIELD: bigint = FieldOperations.FIELD_MODULUS;

/**
 * Challenge Manager
 */
export class ChallengeManager {
  private store: ChallengeStore;
  
  constructor(log?: AppendLog<ChallengeEvent>) {
    this.store = new ChallengeStore(log);
  }
  
  /**
   * Generate a new authentication challenge
   * 
   * @param request - Challenge request with domain
   * @returns Generated challenge with all parameters
   */
  async generateChallenge(request: ChallengeRequest): Promise<AuthChallenge> {
    console.log('\n╔═══════════════════════════════════════════════════════════╗');
    console.log('║       PHASE 1: CHALLENGE GENERATION                       ║');
    console.log('╚═══════════════════════════════════════════════════════════╝\n');
    
    // Stored in canonical form (G-12). Callers pass the verifier's configured domain.
    const domain = canonicalizeDomain(request.domain);
    
    // Step 1: Generate challenge ID
    console.log('Step 1: Generate unique challenge ID');
    const challengeId = this.generateChallengeId();
    console.log(`  Challenge ID: ${challengeId}`);
    
    // Step 2: Sample the challenge uniformly below q (G-5)
    console.log('Step 2: Sample random challenge below q (rejection sampling)');
    const challenge = sampleChallenge().toString(16).padStart(64, '0');
    console.log(`  Challenge: ${challenge.substring(0, 32)}...`);
    
    // Step 3: Set timestamps
    console.log('\nStep 4: Set challenge expiration');
    const createdAt = Date.now();
    const expiresAt = createdAt + CHALLENGE_TTL_MS;
    console.log(`  Created: ${new Date(createdAt).toISOString()}`);
    console.log(`  Expires: ${new Date(expiresAt).toISOString()}`);
    console.log(`  TTL: ${CHALLENGE_TTL_MS / 1000} seconds`);
    
    // Create challenge object
    const authChallenge: AuthChallenge = {
      challengeId,
      challenge,
      domain,
      circuitId: CIRCUIT_ID,
      createdAt,
      expiresAt
    };
    
    // Step 5: Store challenge
    console.log('\nStep 4: Store challenge for verification');
    this.store.store(authChallenge);
    console.log('  ✓ Challenge stored');
    
    console.log('\n═══════════════════════════════════════════════════════════');
    console.log('✅ CHALLENGE GENERATION COMPLETE');
    console.log(`   Domain: ${domain}`);
    console.log(`   Circuit: ${CIRCUIT_ID}`);
    console.log('   Ready for holder to generate proof');
    console.log('═══════════════════════════════════════════════════════════\n');
    
    return authChallenge;
  }
  
  /**
   * Validate a challenge exists and hasn't expired
   * 
   * @param challengeId - Challenge ID to validate
   * @param expectedChallenge - Expected challenge value
   * @returns Validation result
   */
  validateChallenge(
    challengeId: string,
    expectedChallenge: string
  ): { valid: boolean; challenge?: AuthChallenge; error?: string } {
    console.log(`\n[Challenge] Validating challenge: ${challengeId}`);
    
    const challenge = this.store.get(challengeId);
    
    if (!challenge) {
      console.log('  ✗ Challenge not found');
      return { valid: false, error: 'Challenge not found or already used' };
    }
    
    if (Date.now() > challenge.expiresAt) {
      console.log('  ✗ Challenge expired');
      this.store.delete(challengeId);
      return { valid: false, error: 'Challenge has expired' };
    }
    
    if (challenge.challenge !== expectedChallenge) {
      console.log('  ✗ Challenge mismatch');
      return { valid: false, error: 'Challenge value mismatch' };
    }
    
    console.log('  ✓ Challenge valid');
    return { valid: true, challenge };
  }

  /**
   * Atomically validate and consume a challenge (single-use enforcement).
   * The challenge is deleted from the store immediately upon successful validation,
   * preventing any race-condition replays during the verification window.
   */
  validateAndConsume(
    challengeId: string,
    expectedChallenge: string
  ): { valid: boolean; challenge?: AuthChallenge; error?: string } {
    const result = this.validateChallenge(challengeId, expectedChallenge);
    if (result.valid) {
      this.store.delete(challengeId);
      console.log(`  ✓ Challenge consumed (single-use enforced)`);
    }
    return result;
  }
  
  /**
   * Take a challenge by id, atomically and exactly once (G-5). The record is deleted BEFORE any
   * other check, so a second request with the same id fails even if this one later fails, and
   * an expired record is removed too. Callers must do this before any expensive verification.
   */
  consume(challengeId: unknown): { valid: true; challenge: AuthChallenge } | { valid: false; error: string } {
    if (typeof challengeId !== 'string') return { valid: false, error: 'Missing challengeId' };
    const challenge = this.store.get(challengeId);
    if (!challenge) return { valid: false, error: 'Challenge not found or already used' };
    this.store.delete(challengeId);
    if (Date.now() > challenge.expiresAt) return { valid: false, error: 'Challenge has expired' };
    return { valid: true, challenge };
  }

  /**
   * Consume a challenge (mark as used)
   * 
   * @param challengeId - Challenge ID to consume
   */
  consumeChallenge(challengeId: string): void {
    this.store.delete(challengeId);
    console.log(`[Challenge] Challenge ${challengeId} consumed`);
  }
  
  /**
   * Generate unique challenge ID
   */
  private generateChallengeId(): string {
    const timestamp = Date.now().toString(36);
    const random = randomBytes(8).toString('hex');
    return `ch_${timestamp}_${random}`;
  }
}

/**
 * Shared singleton ChallengeManager.
 * All route files (auth-challenge, proof-verification) MUST use this
 * so challenges generated in one route are visible to the other.
 */
let _sharedInstance: ChallengeManager | null = null;

export function getSharedChallengeManager(): ChallengeManager {
  if (!_sharedInstance) {
    _sharedInstance = new ChallengeManager(storeLog<ChallengeEvent>('challenges'));
  }
  return _sharedInstance;
}

export default ChallengeManager;
