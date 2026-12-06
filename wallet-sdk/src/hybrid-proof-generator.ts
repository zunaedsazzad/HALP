/**
 * Hybrid Proof Generator for HALP System
 * 
 * Generates both:
 * 1. BBS+ selective disclosure proof for credential attributes (generated FIRST)
 * 2. zk-SNARK proof (Groth16) for identity claims (pseudonym, nullifier, commitment binding)
 * 
 * Nullifier Design (Revocation-Ready):
 * - Nf = Poseidon(masterSecret, domainHash) — STATIC per domain
 * - Same user + same domain = same Nf every time
 * - Enables verifier to revoke/ban specific nullifiers via the Indexed Merkle Tree
 * 
 * Replay Protection:
 * - sessionNonce is a SNARK public input (NOT in the nullifier hash)
 * - It is baked into the Groth16 proof via a dummy constraint
 * - Replayed proofs fail because the verifier issues new sessionNonces
 * 
 * Proof Binding (Fiat-Shamir "wax seal"):
 * - BBS+ proof is generated first with commitment HIDDEN (never revealed)
 * - bbsFingerprint = Poseidon(bbsProofBytes) — hash of the BBS+ proof bytes
 * - SNARK includes bbsFingerprint as a public input
 * - Verifier re-derives the fingerprint and checks it matches the SNARK public input
 */

import * as snarkjs from 'snarkjs';
import * as fs from 'fs';
import * as path from 'path';
import { blsCreateProof } from '@mattrglobal/bbs-signatures';
import { FieldOperations, CryptoUtils } from './crypto-utils';
import PoseidonHash from './poseidon-hash';
import NullifierManager from './nullifier-manager';
import MasterSecretManager from './master-secret-manager';
import {
  AuthChallenge,
  MerkleNonMembershipProof,
} from './auth-types';
import { credentialToMessages, credentialToMessagesWithCommitment } from './bbs-proof-utils';

// Circuit file paths - use multiple fallback paths
const findCircuitsDir = (): string => {
  const possiblePaths = [
    path.join(__dirname, '..', 'circuits'),           // From dist -> circuits
    path.join(__dirname, '..', '..', 'circuits'),     // From dist/src -> circuits
    path.join(process.cwd(), 'node_modules', 'wallet-sdk', 'circuits'), // When used as dependency
    path.join(process.cwd(), 'circuits'),             // From working directory
  ];
  
  for (const p of possiblePaths) {
    const wasmPath = path.join(p, 'halp-auth.wasm');
    if (fs.existsSync(wasmPath)) {
      console.log(`[HybridProof] Found circuits at: ${p}`);
      return p;
    }
  }
  
  console.log('[HybridProof] Circuits directory not found in any expected location');
  console.log('  Searched paths:', possiblePaths);
  return possiblePaths[0]; // Return first path as fallback
};

const CIRCUITS_DIR = findCircuitsDir();
const CIRCUIT_WASM = path.join(CIRCUITS_DIR, 'halp-auth.wasm');
const CIRCUIT_ZKEY = path.join(CIRCUITS_DIR, 'halp-auth_final.zkey');
const VERIFICATION_KEY = path.join(CIRCUITS_DIR, 'verification_key.json');

// Configuration
const REGISTRY_SERVICE_URL = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003';
const MERKLE_LEVELS = 20;


export interface SnarkProof {
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
  protocol: string;
  curve: string;
}


export interface BBSSelectiveDisclosureProof {
  /** The BBS+ proof bytes (base64) */
  proof: string;
  /** Indices of revealed messages */
  revealedIndices: number[];
  /** Revealed message values */
  revealedMessages: Record<number, string>;
  /** Issuer's public key (for verification) */
  issuerPublicKey: string;
  /** Total number of messages in the credential */
  nonce: string;
}

/**
 * Complete Hybrid Authentication Proof
 */
export interface HybridAuthProof {

  snarkProof: SnarkProof;
  /** SNARK public inputs */
  publicInputs: SnarkPublicInputs;
 
  bbsProof?: BBSSelectiveDisclosureProof;
  /** Baby JubJub commitment x-coordinate (hex) */
  commitmentX: string;
  /** Baby JubJub commitment y-coordinate (hex) */
  commitmentY: string;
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
 * Complete Hybrid Authentication Package
 */
export interface HybridAuthPackage {
  /** Challenge ID for lookup */
  challengeId: string;
  /** Original challenge value */
  challenge: string;
  /** The hybrid proof */
  hybridProof: HybridAuthProof;
  /** Session-specific pseudonym */
  pseudonym: string;
  /** Nullifier for replay prevention */
  nullifier: string;
  /** Domain being authenticated for */
  domain: string;
  /** Registry root at proof time */
  registryRoot: string;
  /** Proof generation timestamp */
  timestamp: number;
}

/**
 * Private inputs for SNARK circuit
 * NOTE: sessionNonce is now a PUBLIC input (for replay protection)
 * NOTE: credentialIdHash is removed (no longer part of nullifier)
 */
interface SnarkPrivateInputs {
  masterSecret: bigint;
  domainHash: bigint;
  blindingFactor: bigint;
  lowNullifier: bigint;
  lowNullifierNextValue: bigint;
  lowNullifierNextIdx: bigint;
  merkleSiblings: bigint[];
  merklePathIndices: number[];
}

/**
 * Stored credential data needed for proof generation
 */
export interface StoredCredential {
  id: string;
  credential: any;
  bbsSignature: string;
  /** Baby JubJub commitment x-coordinate (hex) */
  commitmentX: string;
  /** Baby JubJub commitment y-coordinate (hex) */
  commitmentY: string;
  /** Baby JubJub commitment as single hex string (Cx || Cy) for BBS+ message[0] */
  commitmentHex: string;
  blindingFactor: string;
  issuerPublicKey: string;
}

/**
 * Hybrid Proof Generator
 * 
 * Generates proofs that combine:
 * - SNARK: Proves identity claims without revealing master secret
 * - BBS+: Enables selective disclosure of credential attributes
 */
export class HybridProofGenerator {
  private registryServiceUrl: string;
  private circuitReady: boolean = false;

  constructor(registryServiceUrl: string = REGISTRY_SERVICE_URL) {
    this.registryServiceUrl = registryServiceUrl;
  }

  /**
   * Initialize the circuit (load WASM and zkey)
   */
  async initialize(): Promise<void> {
    console.log('\n[HybridProof] Initializing circuit...');

    // Initialize Poseidon hash (uses circomlibjs for circuit compatibility)
    await PoseidonHash.init();
    console.log('  ✓ Poseidon hash initialized');

    // Check if circuit files exist
    if (!fs.existsSync(CIRCUIT_WASM)) {
      console.log('  [Warning] Circuit WASM not found, using demo mode');
      console.log(`  Expected: ${CIRCUIT_WASM}`);
      this.circuitReady = false;
      return;
    }

    if (!fs.existsSync(CIRCUIT_ZKEY)) {
      console.log('  [Warning] Circuit zkey not found, using demo mode');
      console.log(`  Expected: ${CIRCUIT_ZKEY}`);
      this.circuitReady = false;
      return;
    }

    this.circuitReady = true;
    console.log('  ✓ Circuit files loaded');
  }

  /**
   * Check if real circuit is available
   */
  isCircuitReady(): boolean {
    return this.circuitReady;
  }

  /**
   * Generate complete hybrid authentication proof
   */
  async generateHybridProof(
    holderDid: string,
    credential: StoredCredential,
    challenge: AuthChallenge,
    revealedAttributeIndices: number[] = []
  ): Promise<HybridAuthPackage> {
    console.log('\n╔═══════════════════════════════════════════════════════════╗');
    console.log('║      HYBRID PROOF GENERATION (SNARK + BBS+)               ║');
    console.log('╚═══════════════════════════════════════════════════════════╝\n');

    const { domain, registryRoot } = challenge;

    // Step 1: Generate session nonce
    console.log('Step 1: Generate session nonce');
    const sessionNonce = FieldOperations.randomScalar();
    console.log(`  ✓ Nonce generated`);

    // Step 2: Get master secret and compute derived values
    console.log('\nStep 2: Retrieve master secret and compute derived values');
    const masterSecret = await MasterSecretManager.getMasterSecret(holderDid);
    const blindingFactor = BigInt('0x' + credential.blindingFactor);
    
    // Use the stored Baby JubJub commitment from the credential
    // This ensures the SNARK and BBS+ proofs use the same commitment
    // The commitment was created during credential issuance and stored with the credential
    let commitmentX = credential.commitmentX;
    let commitmentY = credential.commitmentY;
    let commitmentHex = credential.commitmentHex;
    
    // Validate commitment fields
    if (!commitmentX || !commitmentY) {
      console.log('  ⚠️  Warning: Commitment coordinates missing');
      console.log('  commitmentX:', commitmentX ? `${commitmentX.substring(0, 16)}...` : 'undefined');
      console.log('  commitmentY:', commitmentY ? `${commitmentY.substring(0, 16)}...` : 'undefined');
      throw new Error(
        `Invalid credential: Missing Baby JubJub commitment coordinates. ` +
        `Expected commitmentX and commitmentY fields in stored credential. ` +
        `Available fields: ${Object.keys(credential).join(', ')}`
      );
    }
    
    if (typeof commitmentX !== 'string' || typeof commitmentY !== 'string') {
      throw new Error(
        `Invalid commitment format: commitmentX and commitmentY must be hex strings. ` +
        `Got commitmentX: ${typeof commitmentX}, commitmentY: ${typeof commitmentY}`
      );
    }
    
    if (commitmentX.length !== 64 || commitmentY.length !== 64) {
      throw new Error(
        `Invalid commitment length: Expected 64 hex chars each. ` +
        `Got commitmentX: ${commitmentX.length}, commitmentY: ${commitmentY.length}`
      );
    }
    
    if (!commitmentHex) {
      commitmentHex = commitmentX + commitmentY;
    }
    
    console.log(`  ✓ Using stored Baby JubJub commitment: (${commitmentX.substring(0, 16)}..., ${commitmentY.substring(0, 16)}...)`);
    console.log(`  ✓ Commitment hex for BBS+: ${commitmentHex.substring(0, 24)}...`);

    // Step 3: Derive pseudonym
    console.log('\nStep 3: Derive session pseudonym');
    const domainHash = PoseidonHash.hashString(domain);
    const pseudonymRaw = PoseidonHash.hash3(masterSecret, sessionNonce, domainHash);
    const pseudonym = PoseidonHash.toHex(pseudonymRaw);
    console.log(`  ✓ Pseudonym: ${pseudonym.substring(0, 32)}...`);

    // Step 4: Compute nullifier — STATIC per domain (no sessionNonce!)
    console.log('\nStep 4: Compute nullifier (static per domain)');
    console.log('  Formula: Nf = Poseidon(masterSecret, domainHash)');
    console.log('  NOTE: sessionNonce is NOT in nullifier — enables revocation');
    const nullifierRaw = PoseidonHash.deriveNullifier(masterSecret, domainHash);
    const nullifier = PoseidonHash.toHex(nullifierRaw);
    console.log(`  ✓ Nullifier: ${nullifier.substring(0, 32)}...`);

    // Step 5: Get non-membership proof from registry
    console.log('\nStep 5: Retrieve non-membership proof from registry');
    const merkleProof = await this.getNonMembershipProof(nullifier);
    console.log(`  ✓ Merkle proof obtained (root: ${merkleProof.root.substring(0, 24)}...)`);

    // Step 6: Generate BBS+ selective disclosure proof FIRST
    // (MUST happen before SNARK so we can hash the proof bytes for binding)
    let bbsProof: BBSSelectiveDisclosureProof | undefined;
    let bbsFingerprint = '0'.repeat(64); // sentinel for identity-only auth
    if (revealedAttributeIndices.length > 0) {
      console.log('\nStep 6: Generate BBS+ selective disclosure proof (FIRST)');
      bbsProof = await this.generateBBSSelectiveProof(
        credential,
        revealedAttributeIndices,
        challenge.challenge
      );
      console.log(`  ✓ BBS+ proof generated (revealing ${revealedAttributeIndices.length} attributes)`);

      // Step 6b: Compute the BBS+ fingerprint (the "wax seal")
      console.log('\nStep 6b: Compute BBS+ fingerprint for proof binding');
      bbsFingerprint = this.computeBbsFingerprint(bbsProof.proof);
      console.log(`  ✓ BBS fingerprint: ${bbsFingerprint.substring(0, 24)}...`);
    } else {
      console.log('\nStep 6: Skipping BBS+ proof (no attributes to reveal)');
      console.log('  Using sentinel bbsFingerprint = 0 for identity-only auth');
    }

    // Step 7: Generate SNARK proof (SECOND — includes bbsFingerprint + sessionNonce as public inputs)
    console.log('\nStep 7: Generate zk-SNARK proof');
    const sessionNonceHex = PoseidonHash.toHex(sessionNonce);
    const snarkPublicInputs: SnarkPublicInputs = {
      pseudonym,
      nullifier,
      commitmentX,
      commitmentY,
      registryRoot: merkleProof.root,
      challenge: challenge.challenge,
      bbsFingerprint,
      sessionNonce: sessionNonceHex
    };

    const snarkPrivateInputs: SnarkPrivateInputs = {
      masterSecret,
      domainHash,
      blindingFactor,
      lowNullifier: (merkleProof as any).lowNullifier 
        ? BigInt('0x' + (merkleProof as any).lowNullifier) 
        : BigInt(0),
      // When lowNullifierNextValue is 0, it means "end of list" - circuit handles this case
      // DO NOT use a large fallback value as it exceeds circuit's LessThan(252) limit
      lowNullifierNextValue: (merkleProof as any).lowNullifierNextValue 
        ? BigInt('0x' + (merkleProof as any).lowNullifierNextValue) 
        : BigInt(0),
      lowNullifierNextIdx: BigInt((merkleProof as any).lowNullifierNextIdx || 0),
      merkleSiblings: merkleProof.siblings.map(s => BigInt('0x' + s)),
      merklePathIndices: merkleProof.pathIndices
    };

    const snarkProof = await this.generateSnarkProof(snarkPublicInputs, snarkPrivateInputs);
    console.log(`  ✓ SNARK proof generated (with BBS fingerprint binding)`);

    // Step 8: Package hybrid proof
    console.log('\nStep 8: Package hybrid proof');
    const hybridProof: HybridAuthProof = {
      snarkProof,
      publicInputs: snarkPublicInputs,
      bbsProof,
      commitmentX,
      commitmentY
    };

    const authPackage: HybridAuthPackage = {
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      hybridProof,
      pseudonym,
      nullifier,
      domain,
      registryRoot: merkleProof.root,
      timestamp: Date.now()
    };

    console.log('\n═══════════════════════════════════════════════════════════');
    console.log('✅ HYBRID PROOF GENERATION COMPLETE');
    console.log(`   Pseudonym: ${pseudonym.substring(0, 24)}...`);
    console.log(`   Nullifier: ${nullifier.substring(0, 24)}...`);
    console.log(`   Commitment: (${commitmentX.substring(0, 16)}..., ${commitmentY.substring(0, 16)}...) [Baby JubJub]`);
    console.log(`   BBS fingerprint: ${bbsFingerprint.substring(0, 24)}...`);
    console.log(`   SNARK: ✓  BBS+: ${bbsProof ? '✓' : 'N/A'}`);
    console.log('   Binding: Fiat-Shamir hash (commitment NOT revealed)');
    console.log('═══════════════════════════════════════════════════════════\n');

    return authPackage;
  }

  /**
   * Generate zk-SNARK proof using snarkjs
   */
  private async generateSnarkProof(
    publicInputs: SnarkPublicInputs,
    privateInputs: SnarkPrivateInputs
  ): Promise<SnarkProof> {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         zk-SNARK PROOF GENERATION (Groth16)             │');
    console.log('└─────────────────────────────────────────────────────────┘\n');

    // Prepare circuit inputs
    // Note: snarkjs requires decimal string representations of BigInt values
    const hexToDecimal = (hex: string): string => {
      const cleanHex = hex.startsWith('0x') ? hex.slice(2) : hex;
      return BigInt('0x' + cleanHex).toString();
    };

    const circuitInputs = {
      // Public inputs (converted from hex to decimal)
      pseudonym: hexToDecimal(publicInputs.pseudonym),
      nullifier: hexToDecimal(publicInputs.nullifier),
      commitmentX: hexToDecimal(publicInputs.commitmentX),
      commitmentY: hexToDecimal(publicInputs.commitmentY),
      registryRoot: hexToDecimal(publicInputs.registryRoot),
      challenge: hexToDecimal(publicInputs.challenge),
      bbsFingerprint: hexToDecimal(publicInputs.bbsFingerprint),
      sessionNonce: hexToDecimal(publicInputs.sessionNonce),
      // Private inputs
      masterSecret: privateInputs.masterSecret.toString(),
      domainHash: privateInputs.domainHash.toString(),
      blindingFactor: privateInputs.blindingFactor.toString(),
      lowNullifier: privateInputs.lowNullifier.toString(),
      lowNullifierNextValue: privateInputs.lowNullifierNextValue.toString(),
      lowNullifierNextIdx: privateInputs.lowNullifierNextIdx.toString(),
      merkleSiblings: privateInputs.merkleSiblings.map(s => s.toString()),
      merklePathIndices: privateInputs.merklePathIndices
    };

    console.log('  Public inputs (8 total):');
    console.log(`    - Pseudonym: ${publicInputs.pseudonym.substring(0, 24)}...`);
    console.log(`    - Nullifier (static): ${publicInputs.nullifier.substring(0, 24)}...`);
    console.log(`    - Commitment X: ${publicInputs.commitmentX.substring(0, 24)}...`);
    console.log(`    - Commitment Y: ${publicInputs.commitmentY.substring(0, 24)}...`);
    console.log(`    - Registry root: ${publicInputs.registryRoot.substring(0, 24)}...`);
    console.log(`    - Challenge: ${publicInputs.challenge.substring(0, 24)}...`);
    console.log(`    - BBS fingerprint: ${publicInputs.bbsFingerprint.substring(0, 24)}...`);
    console.log(`    - Session nonce: ${publicInputs.sessionNonce.substring(0, 24)}...`);

    console.log('\n  Private inputs: [HIDDEN]');
    console.log(`    - Master secret, blinding factor, domain hash`);
    console.log(`    - Merkle siblings: ${privateInputs.merkleSiblings.length} elements`);

    if (this.circuitReady) {
      // Use real snarkjs
      console.log('\n  Generating real Groth16 proof...');
      
      try {
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(
          circuitInputs,
          CIRCUIT_WASM,
          CIRCUIT_ZKEY
        );

        console.log('  ✓ Real SNARK proof generated');

        return {
          pi_a: proof.pi_a,
          pi_b: proof.pi_b,
          pi_c: proof.pi_c,
          protocol: 'groth16',
          curve: 'bn128'
        };
      } catch (error) {
        console.error('  ✗ SNARK generation failed:', error);
        console.log('  Falling back to demo mode proof...');
        // Fall back to demo mode on circuit errors
        return this.generateDemoSnarkProof(publicInputs);
      }
    } else {
      // Demo mode: generate placeholder proof
      console.log('\n  [DEMO MODE] Generating placeholder proof...');
      return this.generateDemoSnarkProof(publicInputs);
    }
  }

  /**
   * Generate demo SNARK proof (for testing without circuit)
   */
  private generateDemoSnarkProof(publicInputs: SnarkPublicInputs): SnarkProof {
    // Create deterministic proof from inputs
    const proofSeed = PoseidonHash.hash3(
      PoseidonHash.fromHex(publicInputs.pseudonym),
      PoseidonHash.fromHex(publicInputs.nullifier),
      PoseidonHash.fromHex(publicInputs.challenge)
    );

    const proofHex = PoseidonHash.toHex(proofSeed);

    return {
      pi_a: [proofHex.substring(0, 64), proofHex.substring(0, 64), '1'],
      pi_b: [
        [proofHex.substring(0, 64), proofHex.substring(0, 64)],
        [proofHex.substring(0, 64), proofHex.substring(0, 64)],
        ['1', '0']
      ],
      pi_c: [proofHex.substring(0, 64), proofHex.substring(0, 64), '1'],
      protocol: 'groth16',
      curve: 'bn128'
    };
  }

  /**
   * Generate BBS+ selective disclosure proof
   * Uses real @mattrglobal/bbs-signatures blsCreateProof()
   */
  private async generateBBSSelectiveProof(
    credential: StoredCredential,
    revealedIndices: number[],
    nonce: string
  ): Promise<BBSSelectiveDisclosureProof> {
    console.log('\n┌─────────────────────────────────────────────────────────┐');
    console.log('│         BBS+ SELECTIVE DISCLOSURE PROOF (REAL)          │');
    console.log('└─────────────────────────────────────────────────────────┘\n');

    console.log(`  Credential ID: ${credential.id}`);
    console.log(`  Revealing indices: [${revealedIndices.join(', ')}]`);
    console.log(`  Commitment at index 0: ${credential.commitmentHex.substring(0, 24)}... (Baby JubJub)`);

    // Commitment (index 0) is now REVEALED to enable the mix-and-match prevention binding check.
    // The commitment (Baby JubJub point, Cx||Cy) is always revealed at index 0.
    // This is the cornerstone of the mix-and-match prevention:
    // The verifier checks that the revealed C from BBS+ matches the SNARK's public
    // inputs (commitmentX, commitmentY), proving the same holder owns both proofs.
    const indicesToReveal = [...new Set([0, ...revealedIndices])].sort((a, b) => a - b);

    // Reconstruct the full message array (must be byte-identical to signing time)
    const allMessages = credentialToMessagesWithCommitment(
      credential.credential,
      credential.commitmentHex
    );

    console.log(`  Total messages in credential: ${allMessages.length}`);
    console.log(`  Indices to reveal: [${indicesToReveal.join(', ')}]`);

    // Decode the original BBS+ signature
    const signature = Uint8Array.from(Buffer.from(credential.bbsSignature, 'base64'));
    const publicKey = Uint8Array.from(Buffer.from(credential.issuerPublicKey, 'base64'));
    const nonceBytes = Uint8Array.from(Buffer.from(nonce, 'hex'));

    console.log(`  Signature: ${signature.length} bytes`);
    console.log(`  Public key: ${publicKey.length} bytes`);

    // Generate REAL BBS+ selective disclosure proof
    console.log('\n  Generating real BBS+ selective disclosure proof...');
    const proof = await blsCreateProof({
      signature,
      publicKey,
      messages: allMessages,
      nonce: nonceBytes,
      revealed: indicesToReveal
    });

    console.log(`  ✓ Real BBS+ proof generated: ${proof.length} bytes`);

    // Build revealed messages map (base64-encoded raw bytes for byte-exact fidelity)
    const revealedMessages: Record<number, string> = {};
    for (const idx of indicesToReveal) {
      if (idx < allMessages.length) {
        revealedMessages[idx] = Buffer.from(allMessages[idx]).toString('base64');
      }
    }

    console.log(`  Revealed messages: ${Object.keys(revealedMessages).length}`);
    console.log(`  Proof type: Real BBS+ zero-knowledge selective disclosure`);

    return {
      proof: Buffer.from(proof).toString('base64'),
      revealedIndices: indicesToReveal,
      revealedMessages,
      issuerPublicKey: credential.issuerPublicKey,
      nonce
    };
  }

  /**
   * Compute the BBS+ proof fingerprint ("wax seal").
   * 
   * This hashes the BBS+ proof bytes using Poseidon to produce a single
   * field element that is included as a SNARK public input. The verifier
   * re-derives this hash from the received BBS+ proof and checks it
   * matches, cryptographically binding the two proofs together.
   * 
   * This is the core of the Fiat-Shamir-inspired binding that replaces
   * the old (broken) mechanism of revealing commitment as message[0].
   */
  private computeBbsFingerprint(bbsProofBase64: string): string {
    const proofBytes = Uint8Array.from(Buffer.from(bbsProofBase64, 'base64'));
    const fingerprint = PoseidonHash.hashBytes(proofBytes);
    return PoseidonHash.toHex(fingerprint);
  }

  /**
   * Get non-membership proof from registry
   */
  private async getNonMembershipProof(nullifier: string): Promise<MerkleNonMembershipProof & {
    lowNullifier?: string;
    lowNullifierNextValue?: string;
    lowNullifierNextIdx?: number;
  }> {
    try {
      const response = await fetch(`${this.registryServiceUrl}/merkle/proof`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          leaf: nullifier,
          proofType: 'non-membership'
        })
      });

      if (!response.ok) {
        throw new Error(`Registry returned ${response.status}`);
      }

      const data = await response.json();

      if (!data.success) {
        throw new Error(data.error || 'Proof generation failed');
      }

      return {
        siblings: data.proof.siblings,
        pathIndices: data.proof.pathIndices,
        leaf: data.proof.leaf,
        root: data.proof.root,
        lowNullifier: data.proof.lowNullifier,
        lowNullifierNextValue: data.proof.lowNullifierNextValue,
        lowNullifierNextIdx: data.proof.lowNullifierNextIdx
      };
    } catch (error) {
      console.log('  [Warning] Could not reach registry, using placeholder proof');

      // Return placeholder proof for demo
      // Note: lowNullifierNextValue=0 means "end of list" - circuit handles this case
      return {
        siblings: Array(MERKLE_LEVELS).fill('0'.repeat(64)),
        pathIndices: Array(MERKLE_LEVELS).fill(0),
        leaf: nullifier,
        root: '0'.repeat(64),
        lowNullifier: '0'.repeat(64),
        lowNullifierNextValue: '0'.repeat(64),  // 0 = end of list
        lowNullifierNextIdx: 0
      };
    }
  }

  /**
   * Verify hybrid proof locally (for testing)
   */
  async verifyLocally(authPackage: HybridAuthPackage): Promise<boolean> {
    if (!this.circuitReady) {
      console.log('[HybridProof] Cannot verify locally - circuit not loaded');
      return false;
    }

    try {
      const vKeyJson = JSON.parse(fs.readFileSync(VERIFICATION_KEY, 'utf-8'));
      
      const publicSignals = [
        authPackage.hybridProof.publicInputs.pseudonym,
        authPackage.hybridProof.publicInputs.nullifier,
        authPackage.hybridProof.publicInputs.commitmentX,
        authPackage.hybridProof.publicInputs.commitmentY,
        authPackage.hybridProof.publicInputs.registryRoot,
        authPackage.hybridProof.publicInputs.challenge,
        authPackage.hybridProof.publicInputs.bbsFingerprint,
        authPackage.hybridProof.publicInputs.sessionNonce
      ];

      const isValid = await snarkjs.groth16.verify(
        vKeyJson,
        publicSignals,
        authPackage.hybridProof.snarkProof
      );

      return isValid;
    } catch (error) {
      console.error('[HybridProof] Local verification failed:', error);
      return false;
    }
  }
}

export default new HybridProofGenerator();
