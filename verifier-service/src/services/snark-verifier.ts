/**
 * SNARK Verifier for HALP Authentication
 * 
 * Verifies zero-knowledge proofs submitted during authentication.
 * 
 * The proof attests to:
 * 1. Holder knows a valid master secret (ms)
 * 2. Pseudonym P = Poseidon(ms, nonce, domain) is correctly computed
 * 3. Nullifier Nf = Poseidon(ms, domain) is correctly computed (STATIC per domain, for revocation)
 * 4. Baby JubJub Pedersen commitment C = ms·G + r·H is correctly opened
 * 5. Nullifier is not in the registry (non-membership proof — revocation check)
 * 6. sessionNonce is bound into the proof as a public input (replay protection)
 * 7. domainHash is a public input; the caller must compare it with its own domain (G-11)
 * 
 * Fails closed: without a verification key every proof is rejected (no demo mode).
 *
 * R-3: the key must match the PINNED fingerprint VK_SHA256 from configuration (canonical-JSON
 * SHA-256, wallet-sdk vk-pin). Missing pin, unreadable key or a mismatch → not ready, every proof
 * rejected, and app.ts refuses to start. Only NODE_ENV=development may run without a pin: it then
 * trusts the key on disk and prints the hash to pin.
 */

import * as snarkjs from 'snarkjs';
import * as fs from 'fs';
import * as path from 'path';
import { vkHash, parseVkPin } from 'wallet-sdk';

// Circuit file paths
// verifier-service/circuits/ from both src/services/ (ts-node) and dist/services/ (built).
// It used to be path.join(__dirname, '..', 'circuits'), i.e. src/circuits or dist/circuits,
// which do not exist: the key never loaded and every proof was rejected (found while fixing G-2).
const CIRCUITS_DIR = path.join(__dirname, '..', '..', 'circuits');
const VERIFICATION_KEY_PATH = path.join(CIRCUITS_DIR, 'verification_key.json');

// SNARK Proof structure
export interface SnarkProof {
  // Groth16 proof components
  pi_a: string[];  // G1 point
  pi_b: string[][]; // G2 point
  pi_c: string[];  // G1 point
  protocol?: string;
  curve?: string;
}

export interface PublicInputs {
  pseudonym: string;
  nullifier: string;
  /** Baby JubJub Pedersen commitment x-coordinate */
  commitmentX?: string;
  /** Baby JubJub Pedersen commitment y-coordinate */
  commitmentY?: string;
  registryRoot: string;
  challenge: string;
  /** Public since G-11 (index 6, formerly bbsFingerprint). */
  domainHash: string;
  sessionNonce?: string;
  issuerPublicKey?: string;
}

export interface VerificationKey {
  // Groth16 verification key components
  vk_alpha_1: string[];
  vk_beta_2: string[][];
  vk_gamma_2: string[][];
  vk_delta_2: string[][];
  IC: string[][];
}

/**
 * SNARK Verifier Service
 */
export interface VkStatus {
  ready: boolean;
  /** VK_SHA256 of the key on disk (when it could be read) */
  vkHash?: string;
  /** the configured pin, if any */
  pinned?: string;
  error?: string;
}

export class SnarkVerifier {
  private verificationKey: VerificationKey | null = null;
  private circuitId: string = 'halp-auth-v1';
  private circuitReady: boolean = false;
  private vkStatus: VkStatus = { ready: false };
  private readonly vkPath: string;
  private readonly env: NodeJS.ProcessEnv;
  
  constructor(opts: { vkPath?: string; env?: NodeJS.ProcessEnv } = {}) {
    this.vkPath = opts.vkPath ?? VERIFICATION_KEY_PATH;
    this.env = opts.env ?? process.env;
    // Load verification key from file and check it against the pin (R-3)
    this.loadVerificationKey();
  }

  /** Why the verifier is (not) ready: app.ts refuses to start unless ready. */
  status(): VkStatus {
    return { ...this.vkStatus };
  }
  
  /**
   * Check if real circuit verification is available
   */
  isCircuitReady(): boolean {
    return this.circuitReady;
  }

  /** The loaded verification key, or null (callers must then refuse to verify). */
  getVerificationKey(): VerificationKey | null {
    return this.circuitReady ? this.verificationKey : null;
  }
  
  /**
   * Verify a SNARK proof
   * 
   * @param proof - The proof to verify (hex encoded or structured)
   * @param publicInputs - Public inputs for verification (hex format)
   * @param publicSignals - Direct public signals array from proof generation (decimal strings)
   * @returns True if proof is valid
   */
  async verify(proof: string | SnarkProof, publicInputs?: PublicInputs, publicSignals?: string[]): Promise<boolean> {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         SNARK PROOF VERIFICATION                        │');
    console.log('└─────────────────────────────────────────────────────────┘\n');
    
    try {
      // Parse proof if it's a string
      const proofData = typeof proof === 'string' ? this.parseProof(proof) : proof;
      
      console.log('Step 1: Validate proof structure');
      if (!this.validateProofStructure(proofData)) {
        console.log('  ✗ Invalid proof structure');
        return false;
      }
      console.log('  ✓ Proof structure valid');
      
      console.log('\nStep 2: Validate public inputs');
      if (publicInputs) {
        console.log(`  Pseudonym: ${publicInputs.pseudonym.substring(0, 24)}...`);
        console.log(`  Nullifier: ${publicInputs.nullifier.substring(0, 24)}...`);
        console.log(`  Registry Root: ${publicInputs.registryRoot.substring(0, 24)}...`);
        console.log(`  Challenge: ${publicInputs.challenge.substring(0, 24)}...`);
      }
      console.log('  ✓ Public inputs present');
      
      console.log('\nStep 3: Execute pairing check');
      
      // Check if real verification is available
      if (this.circuitReady && this.verificationKey) {
        console.log('  [PRODUCTION MODE] Using snarkjs verification');
        
        // Use publicSignals directly if provided (decimal strings from proof generation)
        // Otherwise, convert from publicInputs (hex strings)
        // Circuit public input order: PUBLIC_SIGNAL_ORDER (auth-checks.ts)
        let signals: string[];
        
        if (publicSignals && publicSignals.length === 8) {
          console.log('  Using direct publicSignals from proof generation');
          signals = publicSignals;
        } else if (publicInputs) {
          console.log('  Converting publicInputs from hex to decimal');
          // Convert hex strings to decimal strings
          const hexToDec = (hex: string) => {
            if (!hex) return '0';
            const cleanHex = hex.startsWith('0x') ? hex.slice(2) : hex;
            return BigInt('0x' + cleanHex).toString();
          };
          signals = [
            hexToDec(publicInputs.pseudonym),
            hexToDec(publicInputs.nullifier),
            hexToDec(publicInputs.commitmentX || '0'),
            hexToDec(publicInputs.commitmentY || '0'),
            hexToDec(publicInputs.registryRoot),
            hexToDec(publicInputs.challenge),
            hexToDec(publicInputs.domainHash),
            hexToDec(publicInputs.sessionNonce || '0')
          ];
        } else {
          signals = [];
        }
        
        console.log(`  Signals: [${signals.slice(0, 2).map(s => s.substring(0, 20) + '...').join(', ')}, ...]`);
        
        try {
          const isValid = await snarkjs.groth16.verify(
            this.verificationKey,
            signals,
            proofData
          );
          
          if (isValid) {
            console.log('  ✓ Pairing check passed');
            console.log('\n✅ SNARK PROOF VERIFIED');
          } else {
            console.log('  ✗ Pairing check failed');
          }
          
          return isValid;
        } catch (error) {
          console.error('  snarkjs verification error:', error);
          return false;
        }
      } else {
        // Fail closed: no verification key means no proof is accepted.
        console.log('  ✗ Verification key not loaded — rejecting proof');
        return false;
      }
      
    } catch (error) {
      console.error('  ✗ Verification error:', error);
      return false;
    }
  }
  
  /**
   * Parse proof from hex string
   */
  private parseProof(proofHex: string): SnarkProof {
    try {
      // Try JSON parse first
      if (proofHex.startsWith('{')) {
        return JSON.parse(proofHex);
      }
      
      // Otherwise, assume it's a simplified format
      // In production, this would parse the actual proof bytes
      return {
        pi_a: [proofHex.substring(0, 64), proofHex.substring(64, 128)],
        pi_b: [[proofHex.substring(128, 192), proofHex.substring(192, 256)]],
        pi_c: [proofHex.substring(256, 320), proofHex.substring(320, 384)],
        protocol: 'groth16',
        curve: 'bls12381'
      };
    } catch {
      // Return a default structure for demo purposes
      return {
        pi_a: ['0', '0'],
        pi_b: [['0', '0']],
        pi_c: ['0', '0'],
        protocol: 'groth16',
        curve: 'bls12381'
      };
    }
  }
  
  /**
   * Validate proof structure
   */
  private validateProofStructure(proof: SnarkProof): boolean {
    // Check required fields exist
    if (!proof.pi_a || !proof.pi_b || !proof.pi_c) {
      return false;
    }
    
    // Check array lengths (Groth16 specific)
    if (proof.pi_a.length < 2) return false;
    if (proof.pi_c.length < 2) return false;
    
    return true;
  }
  
  /**
   * Load the verification key and check it against VK_SHA256 (R-3). Never throws: the result is
   * in status(); anything but a pinned match leaves the verifier not ready (every proof rejected).
   */
  private loadVerificationKey(): void {
    const fail = (error: string, extra: Partial<VkStatus> = {}) => {
      this.verificationKey = null;
      this.circuitReady = false;
      this.vkStatus = { ready: false, error, ...extra };
      console.error(`[SnarkVerifier] ✗ ${error} — every proof will be rejected`);
    };
    let vk: VerificationKey;
    let hash: string;
    try {
      vk = JSON.parse(fs.readFileSync(this.vkPath, 'utf-8'));
      hash = vkHash(vk);
    } catch (e) {
      return fail(`cannot load a Groth16 verification key from ${this.vkPath}: ${(e as Error).message}`);
    }
    const raw = this.env.VK_SHA256;
    if (raw === undefined || raw === '') {
      if (this.env.NODE_ENV !== 'development') {
        return fail(`VK_SHA256 is required (the published fingerprint of the trusted verification key; this key is ${hash})`, { vkHash: hash });
      }
      console.warn(
        `!! [SnarkVerifier] VK_SHA256 is not set (NODE_ENV=development): trusting the key on disk.\n` +
          `!! Pin it with VK_SHA256=${hash}`,
      );
      this.verificationKey = vk;
      this.circuitReady = true;
      this.vkStatus = { ready: true, vkHash: hash };
      return;
    }
    let pin: string;
    try {
      pin = parseVkPin(raw);
    } catch (e) {
      return fail((e as Error).message, { vkHash: hash });
    }
    if (pin !== hash) {
      return fail(`verification key ${hash.slice(0, 16)}… does not match the pinned VK_SHA256 ${pin.slice(0, 16)}…`, { vkHash: hash, pinned: pin });
    }
    this.verificationKey = vk;
    this.circuitReady = true;
    this.vkStatus = { ready: true, vkHash: hash, pinned: pin };
    console.log(`[SnarkVerifier] ✓ Verification key pinned (VK_SHA256 ${hash.slice(0, 16)}…)`);
  }
  
  /**
   * Set verification key (for testing or dynamic loading)
   */
  setVerificationKey(vk: VerificationKey): void {
    // R-3: a replacement key must match the pin too (or the dev trust-on-first-use rule).
    const pin = this.env.VK_SHA256 ? parseVkPin(this.env.VK_SHA256) : undefined;
    const hash = vkHash(vk);
    if (pin ? pin !== hash : this.env.NODE_ENV !== 'development') {
      throw new Error(`setVerificationKey: key ${hash.slice(0, 16)}… is not the pinned verification key`);
    }
    this.verificationKey = vk;
    this.circuitReady = true;
    this.vkStatus = { ready: true, vkHash: hash, ...(pin ? { pinned: pin } : {}) };
  }
}

export default new SnarkVerifier();

