/**
 * Pedersen Commitment Protocol (Baby JubJub)
 * 
 * Implements Pedersen commitments and Schnorr zero-knowledge proofs
 * on the Baby JubJub curve for privacy-preserving credential issuance.
 * 
 * The commitment C = ms·G + r·H is:
 * - Created by the holder during issuance
 * - Proven via Schnorr sigma protocol (lightweight, no SNARK)
 * - Verified by the issuer before signing the credential
 * - Embedded in the BBS+ credential as message[0]
 * - Later verified inside the Groth16 SNARK at authentication time
 */

import { BabyJubCommitment, BabyJubCommitmentData, BabyJubSchnorrProof, BabyJubPoint } from './babyjub-commitment';
import { CryptoUtils } from './crypto-utils';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from 'crypto';

export interface CommitmentData {
  /** Commitment x-coordinate */
  Cx: bigint;
  /** Commitment y-coordinate */
  Cy: bigint;
  /** Commitment as hex string (Cx || Cy, for BBS+ message[0]) */
  commitmentHex: string;
  /** Blinding factor (kept private) */
  blindingFactor: bigint;
}

export interface ZeroKnowledgeProof {
  /** Commitment point */
  Cx: bigint;
  Cy: bigint;
  /** Schnorr proof commitment T */
  Tx: bigint;
  Ty: bigint;
  /** Fiat-Shamir challenge */
  challenge: bigint;
  /** Responses */
  s_ms: bigint;
  s_r: bigint;
  /** Replay protection nonce */
  nonce: Uint8Array;
}

export interface CommitmentRequest {
  holderDid: string;
  pseudonym: Uint8Array;
  /** Baby JubJub commitment as hex string (Cx || Cy) */
  commitment: string;
  proof: ZeroKnowledgeProof;
  revealedAttributes: Record<string, any>;
  credentialSchema: string;
  timestamp: number;
  nonce: Uint8Array;
}

/**
 * Pedersen Commitment Protocol Implementation (Baby JubJub)
 */
export class CommitmentProtocol {
  private initialized = false;

  constructor() {}

  /**
   * Ensure Baby JubJub is initialized
   */
  private async ensureInit(): Promise<void> {
    if (!this.initialized) {
      await BabyJubCommitment.init();
      this.initialized = true;
    }
  }

  /**
   * Create Baby JubJub Pedersen commitment: C = ms·G + r·H
   * 
   * @param masterSecret - Holder's master secret
   * @param blindingFactor - Optional blinding factor (generated if not provided)
   * @returns Commitment data with point coordinates and blinding factor
   */
  async createCommitment(
    masterSecret: bigint,
    blindingFactor?: bigint
  ): Promise<CommitmentData> {
    await this.ensureInit();

    console.log('\n[Creating Baby JubJub Pedersen Commitment]');
    console.log('  Curve: Baby JubJub (embedded in BN254)');
    console.log('  Formula: C = ms·G + r·H');

    const { Cx, Cy, blindingFactor: r } = BabyJubCommitment.createCommitment(masterSecret, blindingFactor);
    const commitmentHex = BabyJubCommitment.commitmentToHex(Cx, Cy);

    console.log(`  ✓ Commitment created: ${commitmentHex.substring(0, 24)}...`);

    return { Cx, Cy, commitmentHex, blindingFactor: r };
  }

  /**
   * Generate Schnorr zero-knowledge proof of commitment opening.
   * Proves knowledge of (ms, r) such that C = ms·G + r·H.
   * Uses Schnorr sigma protocol with Fiat-Shamir transform.
   */
  async generateProof(
    masterSecret: bigint,
    blindingFactor: bigint,
    Cx: bigint,
    Cy: bigint,
    context: Uint8Array
  ): Promise<ZeroKnowledgeProof> {
    await this.ensureInit();

    console.log('\n[Generating Baby JubJub Schnorr Proof]');
    console.log('  Proving knowledge of (ms, r) such that C = ms·G + r·H');

    const proof = BabyJubCommitment.generateSchnorrProof(
      masterSecret, blindingFactor, Cx, Cy, context
    );

    console.log('  ✓ Schnorr proof generated');

    return {
      Cx: proof.Cx,
      Cy: proof.Cy,
      Tx: proof.Tx,
      Ty: proof.Ty,
      challenge: proof.challenge,
      s_ms: proof.s_ms,
      s_r: proof.s_r,
      nonce: proof.nonce
    };
  }

  /**
   * Verify Schnorr zero-knowledge proof.
   * Verifies that prover knows (ms, r) opening of commitment.
   */
  async verifyProof(
    proof: ZeroKnowledgeProof,
    context: Uint8Array
  ): Promise<boolean> {
    await this.ensureInit();

    console.log('\n[Verifying Baby JubJub Schnorr Proof]');

    const schnorrProof: BabyJubSchnorrProof = {
      Cx: proof.Cx,
      Cy: proof.Cy,
      Tx: proof.Tx,
      Ty: proof.Ty,
      challenge: proof.challenge,
      s_ms: proof.s_ms,
      s_r: proof.s_r,
      nonce: proof.nonce
    };

    const isValid = BabyJubCommitment.verifySchnorrProof(schnorrProof, context);

    if (isValid) {
      console.log('  ✓ Proof is VALID — holder knows the commitment opening');
    } else {
      console.log('  ✗ Proof is INVALID');
    }

    return isValid;
  }

  /**
   * Create complete commitment request for credential issuance
   */
  async createCommitmentRequest(
    holderDid: string,
    pseudonym: Uint8Array,
    masterSecret: bigint,
    allAttributes: Record<string, any>,
    revealedAttributeKeys: string[],
    credentialSchema: string
  ): Promise<{ request: CommitmentRequest; blindingFactor: bigint }> {
    await this.ensureInit();

    console.log('\n========== CREATING COMMITMENT REQUEST ==========');
    console.log(`Holder DID: ${holderDid}`);
    console.log(`Credential Schema: ${credentialSchema}`);

    // Create Baby JubJub Pedersen commitment
    const commitmentData = await this.createCommitment(masterSecret);

    // Generate context
    const nonce = randomBytes(32);
    const contextData = Buffer.concat([
      Buffer.from(holderDid, 'utf-8'),
      Buffer.from(credentialSchema, 'utf-8'),
      nonce
    ]);
    const context = sha256(contextData);

    // Generate Schnorr proof
    const proof = await this.generateProof(
      masterSecret,
      commitmentData.blindingFactor,
      commitmentData.Cx,
      commitmentData.Cy,
      context
    );

    // Extract revealed attributes
    const revealedAttributes: Record<string, any> = {};
    for (const key of revealedAttributeKeys) {
      if (key in allAttributes) {
        revealedAttributes[key] = allAttributes[key];
      }
    }

    const request: CommitmentRequest = {
      holderDid,
      pseudonym,
      commitment: commitmentData.commitmentHex,
      proof,
      revealedAttributes,
      credentialSchema,
      timestamp: Date.now(),
      nonce
    };

    console.log('✅ Commitment request created (Baby JubJub Pedersen)');
    console.log('========== REQUEST CREATION COMPLETE ==========\n');

    return {
      request,
      blindingFactor: commitmentData.blindingFactor
    };
  }
}

export default CommitmentProtocol;
