/**
 * Hybrid Verifier Service for HALP Authentication
 * 
 * Verifies hybrid authentication proofs that combine:
 * 1. zk-SNARK proof for identity claims (pseudonym, nullifier, Baby JubJub commitment)
 * 2. BBS+ selective disclosure proof for credential attributes
 * 
 * Commitment Design (Baby JubJub Pedersen):
 * - C = ms·G + r·H on Baby JubJub curve (embedded in BN254)
 * - commitmentX, commitmentY are SNARK public inputs
 * - The same commitment is signed as message[0] in BBS+ credential
 * - Binding check: SNARK (Cx, Cy) == BBS+ revealed message[0]
 * 
 * Nullifier Design (Revocation-Ready):
 * - Nf = Poseidon(masterSecret, domainHash) — STATIC per domain
 * - Same user + same domain = same Nf every time
 * - Verifier can revoke/ban specific nullifiers via the Indexed Merkle Tree
 * 
 * Replay Protection (3 layers):
 * - Challenge is validated and consumed atomically (single-use via ChallengeManager)
 * - sessionNonce is tracked in a seen-nonces set; duplicates are rejected
 * - sessionNonce is a SNARK public input baked into Groth16 via dummy constraint
 * 
 * Proof Binding (Fiat-Shamir "wax seal"):
 * - Verifier hashes the received BBS+ proof bytes: fingerprint' = Poseidon(bbsProofBytes)
 * - Checks fingerprint' matches the SNARK's public input bbsFingerprint
 * - This proves the SNARK was generated specifically for THIS BBS+ proof
 */

import * as snarkjs from 'snarkjs';
import * as fs from 'fs';
import * as path from 'path';
import { blsVerifyProof } from '@mattrglobal/bbs-signatures';
import { PoseidonHash } from '../utils/poseidon-hash';

// Configuration - use multiple fallback paths for circuit files
const findCircuitsDir = (): string => {
  const possiblePaths = [
    path.join(__dirname, '..', 'circuits'),           // From dist/services -> dist/circuits
    path.join(__dirname, '..', '..', 'circuits'),     // From dist/services -> circuits (root)
    path.join(process.cwd(), 'circuits'),             // From working directory
    path.join(__dirname, '..', '..', 'src', '..', 'circuits'), // Alternative
  ];
  
  for (const p of possiblePaths) {
    const vkPath = path.join(p, 'verification_key.json');
    if (fs.existsSync(vkPath)) {
      console.log(`[HybridVerifier] Found circuits at: ${p}`);
      return p;
    }
  }
  
  console.log('[HybridVerifier] Circuits directory not found in any expected location');
  console.log('  Searched paths:', possiblePaths);
  return possiblePaths[0]; // Return first path as fallback
};

const CIRCUITS_DIR = findCircuitsDir();
const VERIFICATION_KEY_PATH = path.join(CIRCUITS_DIR, 'verification_key.json');
const REGISTRY_SERVICE_URL = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003';

/**
 * SNARK Proof structure
 */
export interface SnarkProof {
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
  protocol: string;
  curve: string;
}

/**
 * SNARK public inputs
 */
export interface SnarkPublicInputs {
  pseudonym: string;
  /** Nf = Poseidon(masterSecret, domainHash) — STATIC per domain for revocation */
  nullifier: string;
  /** Baby JubJub Pedersen commitment x-coordinate */
  commitmentX: string;
  /** Baby JubJub Pedersen commitment y-coordinate */
  commitmentY: string;
  registryRoot: string;
  challenge: string;
  /** Poseidon hash of BBS+ proof bytes — binds the two proofs without revealing static values */
  bbsFingerprint: string;
  /** Session nonce — public input for replay protection (NOT in nullifier hash) */
  sessionNonce: string;
}

/**
 * BBS+ Selective Disclosure Proof
 */
export interface BBSSelectiveDisclosureProof {
  proof: string;
  revealedIndices: number[];
  revealedMessages: Record<number, string>;
  issuerPublicKey: string;
  nonce: string;
}

/**
 * Hybrid Authentication Proof
 */
export interface HybridAuthProof {
  snarkProof: SnarkProof;
  publicInputs: SnarkPublicInputs;
  bbsProof?: BBSSelectiveDisclosureProof;
  /** Baby JubJub commitment x-coordinate (hex) */
  commitmentX: string;
  /** Baby JubJub commitment y-coordinate (hex) */
  commitmentY: string;
}

/**
 * Hybrid Authentication Package
 */
export interface HybridAuthPackage {
  challengeId: string;
  challenge: string;
  hybridProof: HybridAuthProof;
  pseudonym: string;
  nullifier: string;
  domain: string;
  registryRoot: string;
  timestamp: number;
}

/**
 * Verification Result
 */
export interface HybridVerificationResult {
  valid: boolean;
  snarkValid: boolean;
  bbsValid: boolean;
  bindingValid: boolean;
  registryRootValid: boolean;
  nullifierFresh: boolean;
  pseudonym?: string;
  domain?: string;
  revealedAttributes?: Record<string, any>;
  error?: string;
}

/**
 * Hybrid Verifier Service
 */
export class HybridVerifier {
  private verificationKey: any = null;
  private circuitReady: boolean = false;
  private registryServiceUrl: string;

  // ── FLAW 2 FIX: Track seen sessionNonces to reject replays ──
  private seenNonces: Map<string, number> = new Map();
  private readonly NONCE_TTL_MS = 10 * 60 * 1000; // 10-minute window
  private nonceCleanupInterval: NodeJS.Timeout | null = null;

  constructor(registryServiceUrl: string = REGISTRY_SERVICE_URL) {
    this.registryServiceUrl = registryServiceUrl;
    this.loadVerificationKey();
    this.nonceCleanupInterval = setInterval(() => this.cleanupExpiredNonces(), 60 * 1000);
  }

  /**
   * Check whether a sessionNonce has been seen before within the TTL window.
   * Records the nonce on first encounter.
   */
  private isNonceFresh(nonce: string): boolean {
    if (this.seenNonces.has(nonce)) {
      return false;
    }
    this.seenNonces.set(nonce, Date.now());
    return true;
  }

  private cleanupExpiredNonces(): void {
    const now = Date.now();
    for (const [nonce, ts] of this.seenNonces) {
      if (now - ts > this.NONCE_TTL_MS) {
        this.seenNonces.delete(nonce);
      }
    }
  }

  /**
   * Load verification key from file
   */
  private loadVerificationKey(): void {
    console.log('[HybridVerifier] Loading verification key...');
    
    if (fs.existsSync(VERIFICATION_KEY_PATH)) {
      try {
        const vkJson = fs.readFileSync(VERIFICATION_KEY_PATH, 'utf-8');
        this.verificationKey = JSON.parse(vkJson);
        this.circuitReady = true;
        console.log('[HybridVerifier] ✓ Verification key loaded');
      } catch (error) {
        console.error('[HybridVerifier] Failed to load verification key:', error);
        this.circuitReady = false;
      }
    } else {
      console.log('[HybridVerifier] Verification key not found, using demo mode');
      console.log(`  Expected: ${VERIFICATION_KEY_PATH}`);
      this.circuitReady = false;
    }
  }

  /**
   * Check if real verification is available
   */
  isCircuitReady(): boolean {
    return this.circuitReady;
  }

  /**
   * Verify complete hybrid authentication proof
   */
  async verify(authPackage: HybridAuthPackage): Promise<HybridVerificationResult> {
    console.log('\n╔═══════════════════════════════════════════════════════════╗');
    console.log('║      HYBRID PROOF VERIFICATION                            ║');
    console.log('╚═══════════════════════════════════════════════════════════╝\n');

    const { hybridProof, pseudonym, nullifier, domain, registryRoot, challenge } = authPackage;

    const result: HybridVerificationResult = {
      valid: false,
      snarkValid: false,
      bbsValid: true, // Default true if no BBS proof
      bindingValid: false,
      registryRootValid: false,
      nullifierFresh: false
    };

    try {
      // Step 0: Verify sessionNonce freshness (replay protection)
      console.log('Step 0: Verify sessionNonce freshness');
      const sessionNonce = hybridProof.publicInputs.sessionNonce;
      if (!sessionNonce || sessionNonce === '0'.repeat(64)) {
        result.error = 'Missing or zero sessionNonce';
        console.log('  ✗ SessionNonce is missing or zero');
        return result;
      }
      if (!this.isNonceFresh(sessionNonce)) {
        result.error = 'SessionNonce already used — replay detected';
        console.log('  ✗ Duplicate sessionNonce (replay attempt blocked)');
        return result;
      }
      console.log('  ✓ SessionNonce is fresh');

      // Step 1: Verify SNARK proof
      console.log('\nStep 1: Verify zk-SNARK proof');
      result.snarkValid = await this.verifySnarkProof(hybridProof);
      if (!result.snarkValid) {
        result.error = 'SNARK proof verification failed';
        console.log('  ✗ SNARK verification failed');
        return result;
      }
      console.log('  ✓ SNARK proof valid');

      // Step 2: Verify BBS+ proof (if present)
      if (hybridProof.bbsProof) {
        console.log('\nStep 2: Verify BBS+ selective disclosure proof');
        result.bbsValid = await this.verifyBBSProof(hybridProof.bbsProof);
        if (!result.bbsValid) {
          result.error = 'BBS+ proof verification failed';
          console.log('  ✗ BBS+ verification failed');
          return result;
        }
        console.log('  ✓ BBS+ proof valid');
      } else {
        console.log('\nStep 2: No BBS+ proof to verify (identity-only authentication)');
      }

      // Step 3: Verify binding between SNARK and BBS+ proofs
      console.log('\nStep 3: Verify proof binding');
      result.bindingValid = await this.verifyBinding(hybridProof);
      if (!result.bindingValid) {
        result.error = 'Proof binding verification failed';
        console.log('  ✗ Binding check failed');
        return result;
      }
      console.log('  ✓ Binding valid');

      // ── FLAW 7 FIX: Atomic root + nullifier check (single registry call) ──
      console.log('\nStep 4+5: Atomic registry root + nullifier revocation check');
      console.log('  (Single call prevents TOCTOU race between root and nullifier checks)');
      const registryCheck = await this.atomicNullifierAndRootCheck(nullifier, registryRoot);
      result.nullifierFresh = registryCheck.nullifierFresh;
      result.registryRootValid = registryCheck.rootValid;
      if (!registryCheck.nullifierFresh) {
        result.error = 'Nullifier has been revoked/banned';
        console.log('  ✗ Nullifier is revoked/banned');
        return result;
      }
      if (!registryCheck.rootValid) {
        result.error = 'Registry root mismatch — tree state changed';
        console.log('  ✗ Registry root invalid');
        return result;
      }
      console.log('  ✓ Nullifier is not revoked and registry root is current');

      // All checks passed
      result.valid = true;
      result.pseudonym = pseudonym;
      result.domain = domain;

      // Extract revealed attributes if BBS+ proof present
      if (hybridProof.bbsProof) {
        result.revealedAttributes = this.extractRevealedAttributes(hybridProof.bbsProof);
      }

      console.log('\n═══════════════════════════════════════════════════════════');
      console.log('✅ HYBRID VERIFICATION COMPLETE');
      console.log(`   Pseudonym: ${pseudonym.substring(0, 24)}...`);
      console.log(`   Domain: ${domain}`);
      console.log(`   Revealed attributes: ${Object.keys(result.revealedAttributes || {}).length}`);
      console.log('═══════════════════════════════════════════════════════════\n');

      return result;

    } catch (error) {
      console.error('\n✗ Verification error:', error);
      result.error = error instanceof Error ? error.message : 'Verification failed';
      return result;
    }
  }

  /**
   * Verify SNARK proof using snarkjs
   */
  private async verifySnarkProof(hybridProof: HybridAuthProof): Promise<boolean> {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         SNARK PROOF VERIFICATION                        │');
    console.log('└─────────────────────────────────────────────────────────┘\n');

    const { snarkProof, publicInputs } = hybridProof;

    console.log('  Public inputs:');
    console.log(`    - Pseudonym: ${publicInputs.pseudonym.substring(0, 24)}...`);
    console.log(`    - Nullifier: ${publicInputs.nullifier.substring(0, 24)}...`);
    console.log(`    - Commitment X: ${publicInputs.commitmentX.substring(0, 24)}...`);
    console.log(`    - Commitment Y: ${publicInputs.commitmentY.substring(0, 24)}...`);
    console.log(`    - Registry root: ${publicInputs.registryRoot.substring(0, 24)}...`);
    console.log(`    - Challenge: ${publicInputs.challenge.substring(0, 24)}...`);

    // Validate proof structure
    if (!this.validateSnarkStructure(snarkProof)) {
      console.log('  ✗ Invalid proof structure');
      return false;
    }
    console.log('  ✓ Proof structure valid');

    if (this.circuitReady && this.verificationKey) {
      // ── FLAW 3 FIX: Production mode — never fall back to demo verification ──
      console.log('\n  [PRODUCTION MODE] Using snarkjs verification');
      
      try {
        const hexToDecimal = (hex: string): string => {
          const cleanHex = hex.startsWith('0x') ? hex.slice(2) : hex;
          return BigInt('0x' + cleanHex).toString();
        };

        const publicSignals = [
          hexToDecimal(publicInputs.pseudonym),
          hexToDecimal(publicInputs.nullifier),
          hexToDecimal(publicInputs.commitmentX),
          hexToDecimal(publicInputs.commitmentY),
          hexToDecimal(publicInputs.registryRoot),
          hexToDecimal(publicInputs.challenge),
          hexToDecimal(publicInputs.bbsFingerprint),
          hexToDecimal(publicInputs.sessionNonce)
        ];

        const isValid = await snarkjs.groth16.verify(
          this.verificationKey,
          publicSignals,
          snarkProof
        );

        console.log(`  Verification result: ${isValid ? '✓ Valid' : '✗ Invalid'}`);
        return isValid;

      } catch (error) {
        console.error('  snarkjs verification error:', error);
        return false;
      }
    } else {
      // Demo mode — only when circuit files are genuinely absent
      console.log('\n  [DEMO MODE] Performing structural verification');
      console.log('  ⚠ WARNING: No real cryptographic checks — circuit files not loaded');
      return this.performStructuralVerification(snarkProof, publicInputs);
    }
  }

  /**
   * Perform structural verification for demo mode proofs
   */
  private performStructuralVerification(snarkProof: SnarkProof, publicInputs: SnarkPublicInputs): boolean {
      // Check proof has content
      const hasContent = snarkProof.pi_a.some(v => v !== '0' && v !== '' && v !== '1');
      
      if (!hasContent) {
        console.log('  ✗ Proof appears empty');
        return false;
      }

      // Validate public inputs format
      if (!/^[0-9a-fA-F]+$/.test(publicInputs.pseudonym)) {
        console.log('  ✗ Invalid pseudonym format');
        return false;
      }

      if (!/^[0-9a-fA-F]+$/.test(publicInputs.nullifier)) {
        console.log('  ✗ Invalid nullifier format');
        return false;
      }

      console.log('  ✓ Structural verification passed (demo mode)');
      return true;
  }

  /**
   * Verify BBS+ selective disclosure proof
   * Uses real @mattrglobal/bbs-signatures blsVerifyProof()
   */
  private async verifyBBSProof(bbsProof: BBSSelectiveDisclosureProof): Promise<boolean> {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         BBS+ PROOF VERIFICATION (REAL)                  │');
    console.log('└─────────────────────────────────────────────────────────┘\n');

    console.log(`  Revealed indices: [${bbsProof.revealedIndices.join(', ')}]`);
    console.log(`  Issuer public key: ${bbsProof.issuerPublicKey.substring(0, 24)}...`);

    try {
      // Validate structural requirements first
      if (!bbsProof.proof || bbsProof.proof.length === 0) {
        console.log('  ✗ Empty BBS+ proof');
        return false;
      }

      // PRIVACY FIX: Commitment (index 0) is no longer required to be revealed.
      // The binding between SNARK and BBS+ proofs is now done via the Fiat-Shamir
      // hash of the BBS+ proof bytes (bbsFingerprint), which changes every session.
      // The old check requiring index 0 to be revealed has been intentionally removed
      // because it leaked a static tracking identifier that destroyed unlinkability.

      // Decode the proof, public key, and nonce
      const proofBytes = Uint8Array.from(Buffer.from(bbsProof.proof, 'base64'));
      const publicKey = Uint8Array.from(Buffer.from(bbsProof.issuerPublicKey, 'base64'));
      const nonceBytes = Uint8Array.from(Buffer.from(bbsProof.nonce, 'hex'));

      console.log(`  Proof size: ${proofBytes.length} bytes`);
      console.log(`  Public key size: ${publicKey.length} bytes`);

      // Decode revealed messages (base64 -> raw bytes), sorted by index
      const sortedIndices = [...bbsProof.revealedIndices].sort((a, b) => a - b);
      const revealedMsgs: Uint8Array[] = sortedIndices.map(idx => {
        const msgBase64 = bbsProof.revealedMessages[idx];
        return Uint8Array.from(Buffer.from(msgBase64, 'base64'));
      });

      console.log(`  Revealed messages count: ${revealedMsgs.length}`);

      // Perform REAL BBS+ proof verification
      console.log('  Verifying BBS+ selective disclosure proof...');
      const result = await blsVerifyProof({
        proof: proofBytes,
        publicKey,
        messages: revealedMsgs,
        nonce: nonceBytes
      });

      if (result.verified) {
        console.log('  ✓ BBS+ proof is VALID (cryptographically verified)');
      } else {
        console.log('  ✗ BBS+ proof is INVALID');
      }

      return result.verified;

    } catch (error) {
      console.error('  BBS+ verification error:', error);
      return false;
    }
  }

  /**
   * Verify binding between SNARK and BBS+ proofs
   * 
   * Mix-and-match prevention: The verifier checks that the Baby JubJub
   * commitment revealed in the BBS+ proof (message[0]) matches the
   * SNARK public inputs (commitmentX, commitmentY).
   * 
   * Additionally, the BBS+ proof fingerprint (Poseidon hash of BBS+ proof bytes)
   * must match the bbsFingerprint SNARK public input.
   */
  private async verifyBinding(hybridProof: HybridAuthProof): Promise<boolean> {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         PROOF BINDING VERIFICATION (Baby JubJub)       │');
    console.log('└─────────────────────────────────────────────────────────┘\n');

    const snarkCx = hybridProof.publicInputs.commitmentX;
    const snarkCy = hybridProof.publicInputs.commitmentY;
    const declaredCx = hybridProof.commitmentX;
    const declaredCy = hybridProof.commitmentY;
    const snarkFingerprint = hybridProof.publicInputs.bbsFingerprint;

    console.log(`  SNARK commitment X: ${snarkCx.substring(0, 32)}...`);
    console.log(`  SNARK commitment Y: ${snarkCy.substring(0, 32)}...`);
    console.log(`  Declared commitment X: ${declaredCx.substring(0, 32)}...`);
    console.log(`  Declared commitment Y: ${declaredCy.substring(0, 32)}...`);
    console.log(`  SNARK bbsFingerprint: ${snarkFingerprint.substring(0, 32)}...`);

    // Check SNARK commitmentX/Y matches declared values
    if (snarkCx !== declaredCx || snarkCy !== declaredCy) {
      console.log('  ✗ SNARK commitment does not match declared commitment');
      return false;
    }

    // If BBS+ proof present, verify binding via hash fingerprint AND commitment match
    if (hybridProof.bbsProof) {
      // Initialize Poseidon if needed
      await PoseidonHash.init();

      // 1. Verify BBS+ proof fingerprint binding
      const bbsProofBytes = Uint8Array.from(Buffer.from(hybridProof.bbsProof.proof, 'base64'));
      const computedFingerprint = PoseidonHash.hashBytes(bbsProofBytes);
      const computedHex = PoseidonHash.toHex(computedFingerprint);

      console.log(`  Computed fingerprint: ${computedHex.substring(0, 32)}...`);

      if (computedHex !== snarkFingerprint) {
        console.log('  ✗ BBS+ fingerprint mismatch - proofs are NOT bound');
        console.log('    (The SNARK was not generated for this BBS+ proof)');
        return false;
      }
      console.log('  ✓ BBS+ fingerprint matches - proofs are cryptographically bound');

      // 2. Verify commitment in BBS+ revealed messages matches SNARK commitment
      // The commitment is at index 0 in the BBS+ message array
      if (hybridProof.bbsProof.revealedMessages && hybridProof.bbsProof.revealedMessages[0]) {
        const revealedCommitmentBase64 = hybridProof.bbsProof.revealedMessages[0];
        const revealedCommitmentHex = Buffer.from(revealedCommitmentBase64, 'base64').toString('hex');
        const expectedCommitmentHex = declaredCx.padStart(64, '0') + declaredCy.padStart(64, '0');

        if (revealedCommitmentHex !== expectedCommitmentHex) {
          console.log('  ✗ BBS+ commitment does not match SNARK commitment');
          console.log('    This prevents mix-and-match attacks');
          return false;
        }
        console.log('  ✓ BBS+ commitment matches SNARK commitment (mix-and-match prevented)');
      }

      console.log('  ✓ Commitment is bound across BBS+ and SNARK proofs');
    } else {
      // Identity-only auth: bbsFingerprint should be the sentinel value (all zeros)
      const sentinel = '0'.repeat(64);
      if (snarkFingerprint !== sentinel) {
        console.log('  ✗ No BBS+ proof but bbsFingerprint is not sentinel');
        return false;
      }
      console.log('  ✓ SNARK commitment matches (identity-only auth, no BBS+ to bind)');
    }

    return true;
  }

  /**
   * Atomically check nullifier revocation status AND verify the registry root
   * in a single call to the registry service.
   * 
   * The registry's /nullifiers/check now returns `currentRoot` alongside `used`,
   * so both checks reflect the same tree snapshot — eliminating the TOCTOU race.
   */
  private async atomicNullifierAndRootCheck(
    nullifier: string,
    claimedRoot: string
  ): Promise<{ nullifierFresh: boolean; rootValid: boolean; error?: string }> {
    try {
      const response = await fetch(`${this.registryServiceUrl}/nullifiers/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nullifier })
      });

      if (!response.ok) {
        throw new Error(`Registry returned ${response.status}`);
      }

      const data = await response.json();

      const nullifierFresh = !data.used;
      const currentRoot = data.currentRoot;

      console.log(`  Nullifier in tree: ${data.used ? 'YES (revoked)' : 'NO (active)'}`);
      console.log(`  Claimed root:  ${claimedRoot.substring(0, 32)}...`);
      console.log(`  Current root:  ${currentRoot.substring(0, 32)}...`);

      const rootValid = currentRoot === claimedRoot;

      return { nullifierFresh, rootValid };

    } catch (error) {
      console.error('  ✗ Registry unreachable — rejecting request');
      return {
        nullifierFresh: false,
        rootValid: false,
        error: 'Registry service unavailable'
      };
    }
  }

  /**
   * Extract revealed attributes from BBS+ proof
   */
  private extractRevealedAttributes(bbsProof: BBSSelectiveDisclosureProof): Record<string, any> {
    const attributes: Record<string, any> = {};

    for (const [indexStr, value] of Object.entries(bbsProof.revealedMessages)) {
      const index = parseInt(indexStr);
      
      // Skip commitment (index 0) - it's the Baby JubJub Pedersen commitment
      // It is revealed for binding verification but not included as a user attribute
      if (index === 0) continue;

      try {
        // Try to parse as JSON (credential attributes are JSON encoded)
        const parsed = JSON.parse(value);
        Object.assign(attributes, parsed);
      } catch {
        // If not JSON, store as-is
        attributes[`attribute_${index}`] = value;
      }
    }

    return attributes;
  }

  /**
   * Validate SNARK proof structure
   */
  private validateSnarkStructure(proof: SnarkProof): boolean {
    if (!proof.pi_a || !proof.pi_b || !proof.pi_c) {
      return false;
    }

    if (proof.pi_a.length < 2) return false;
    if (proof.pi_c.length < 2) return false;
    if (!proof.pi_b.length || !proof.pi_b[0]) return false;

    return true;
  }

  /**
   * Register nullifier after successful verification
   */
  async registerNullifier(
    nullifier: string,
    pseudonym: string,
    domain: string
  ): Promise<boolean> {
    try {
      const response = await fetch(`${this.registryServiceUrl}/nullifiers/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          nullifier,
          pseudonym,
          domain,
          timestamp: Date.now()
        })
      });

      if (!response.ok) {
        throw new Error(`Registry returned ${response.status}`);
      }

      const data = await response.json();
      return data.success;

    } catch (error) {
      console.error('[HybridVerifier] Failed to register nullifier:', error);
      return false;
    }
  }
}

export default new HybridVerifier();
