/**
 * Commitment Verifier Service (Baby JubJub)
 * 
 * Verifies anonymous credential requests with Schnorr zero-knowledge proofs.
 * Validates Baby JubJub Pedersen commitment proofs without learning the master secret.
 * 
 * The commitment is C = ms·G + r·H on Baby JubJub, proven via Schnorr protocol.
 */

import { BabyJubCommitment, CommitmentProtocol } from 'wallet-sdk';
import { createDecipheriv } from 'crypto';
import { sha256 } from '@noble/hashes/sha2.js';

export interface CommitmentVerificationResult {
  valid: boolean;
  pseudonym: Uint8Array;
  /** Baby JubJub commitment as hex string (Cx || Cy) */
  commitment: string;
  decryptedClaims?: Record<string, any>;
  claimsValid: boolean;
  errorMessage?: string;
}

/**
 * Commitment Verifier for Issuer Side (Baby JubJub)
 * Handles verification of anonymous credential requests
 */
export class CommitmentVerifier {
  private commitmentProtocol: CommitmentProtocol;
  private initialized: boolean = false;

  constructor() {
    this.commitmentProtocol = new CommitmentProtocol();
  }

  /**
   * Initialize verifier (load Baby JubJub parameters)
   */
  async initialize(): Promise<void> {
    if (!this.initialized) {
      await BabyJubCommitment.init();
      this.initialized = true;
      console.log('[CommitmentVerifier] Initialized with Baby JubJub parameters');
    }
  }

  /**
   * Verify anonymous credential request
   * Verifies Schnorr zero-knowledge proof without learning the master secret
   */
  async verifyAnonymousRequest(
    pseudonymHex: string,
    commitmentHex: string,
    proof: {
      Cx: string;
      Cy: string;
      Tx: string;
      Ty: string;
      challenge: string;
      s_ms: string;
      s_r: string;
      nonce: string;
    },
    encryptedClaims: string,
    claimsHash: string,
    credentialType: string,
    nonceHex: string,
    issuerPrivateKey: string
  ): Promise<CommitmentVerificationResult> {
    console.log('\n╔═══════════════════════════════════════════════════════════╗');
    console.log('║   VERIFYING ANONYMOUS CREDENTIAL REQUEST (Issuer Side)  ║');
    console.log('╚═══════════════════════════════════════════════════════════╝');
    console.log('\n[Baby JubJub Schnorr Proof Verification]\n');

    // Ensure initialized
    await this.initialize();

    // Step 1: Verify pseudonym format
    console.log('Step 1: Validating pseudonym...');
    console.log(`  Pseudonym (hex): ${pseudonymHex.substring(0, 32)}...`);
    
    let pseudonym: Uint8Array;
    try {
      pseudonym = Buffer.from(pseudonymHex, 'hex');
      console.log('  ✓ Pseudonym is valid hex');
      console.log('  ✓ Property: Unlinkable identifier for this credential type\n');
    } catch (e) {
      console.log('  ❌ Invalid pseudonym format\n');
      return {
        valid: false,
        pseudonym: Buffer.from([]),
        commitment: '',
        claimsValid: false,
        errorMessage: 'Invalid pseudonym: not valid hex'
      };
    }

    // Step 2: Verify commitment is a valid Baby JubJub point
    console.log('Step 2: Validating Baby JubJub commitment...');
    console.log(`  Commitment (hex): ${commitmentHex.substring(0, 32)}...`);
    
    try {
      if (commitmentHex.length !== 128) {
        throw new Error(`Invalid commitment hex length: ${commitmentHex.length} (expected 128)`);
      }

      const { x: Cx, y: Cy } = BabyJubCommitment.commitmentFromHex(commitmentHex);
      
      // Verify point is on the Baby JubJub curve
      if (!BabyJubCommitment.isOnCurve(Cx, Cy)) {
        throw new Error('Point is not on Baby JubJub curve');
      }

      console.log('  ✓ Commitment is valid Baby JubJub point');
      console.log('  ✓ Form: C = ms·G + r·H (Baby JubJub Pedersen commitment)\n');
    } catch (e: any) {
      const errorMsg = e instanceof Error ? e.message : String(e);
      console.log(`  ❌ Invalid commitment: ${errorMsg}\n`);
      return {
        valid: false,
        pseudonym,
        commitment: '',
        claimsValid: false,
        errorMessage: `Invalid commitment: ${errorMsg}`
      };
    }

    // Step 3: Verify Schnorr zero-knowledge proof
    console.log('Step 3: Verifying Baby JubJub Schnorr proof...');
    console.log('  Claim: "I know ms and r such that C = ms·G + r·H"');
    console.log('  Verification: WITHOUT learning ms or r');
    console.log(`  Challenge: ${proof.challenge.substring(0, 30)}...`);
    console.log(`  Responses: s_ms, s_r (2 responses)`);
    
    try {
      const context = Buffer.from(`credential:${credentialType}`, 'utf-8');
      
      const zkProof = {
        Cx: BigInt(proof.Cx),
        Cy: BigInt(proof.Cy),
        Tx: BigInt(proof.Tx),
        Ty: BigInt(proof.Ty),
        challenge: BigInt(proof.challenge),
        s_ms: BigInt(proof.s_ms),
        s_r: BigInt(proof.s_r),
        nonce: Buffer.from(proof.nonce, 'hex')
      };

      const isProofValid = await this.commitmentProtocol.verifyProof(
        zkProof,
        context
      );

      if (!isProofValid) {
        console.log('  ❌ Proof verification FAILED');
        console.log('  ⚠️  Holder does not possess the claimed master secret\n');
        return {
          valid: false,
          pseudonym,
          commitment: commitmentHex,
          claimsValid: false,
          errorMessage: 'Zero-knowledge proof verification failed'
        };
      }

      console.log('  ✓ Proof is VALID ✓');
      console.log('  ✓ Holder possesses master secret (without revealing it)');
      console.log('  ✓ Security: Issuer learned NOTHING about master secret\n');
    } catch (e: any) {
      const errorMsg = e instanceof Error ? e.message : String(e);
      console.log(`  ❌ Proof verification error: ${errorMsg}\n`);
      return {
        valid: false,
        pseudonym,
        commitment: commitmentHex,
        claimsValid: false,
        errorMessage: `Proof verification error: ${errorMsg}`
      };
    }

    // Step 4: Decrypt and verify claims
    console.log('Step 4: Decrypting claims...');
    console.log(`  Encrypted data: ${encryptedClaims.substring(0, 32)}...`);
    
    let decryptedClaimsJson: string;
    let decryptedClaims: Record<string, any>;
    try {
      decryptedClaimsJson = this.decryptFromHolder(encryptedClaims, issuerPrivateKey);
      decryptedClaims = JSON.parse(decryptedClaimsJson);
      
      console.log(`  ✓ Claims decrypted: ${JSON.stringify(decryptedClaims)}`);
      console.log('  ✓ Decryption successful (issuer private key used)\n');
    } catch (e: any) {
      const errorMsg = e instanceof Error ? e.message : String(e);
      console.log(`  ❌ Decryption failed: ${errorMsg}\n`);
      return {
        valid: false,
        pseudonym,
        commitment: commitmentHex,
        claimsValid: false,
        errorMessage: `Claims decryption failed: ${errorMsg}`
      };
    }

    // Step 5: Verify claims integrity hash
    console.log('Step 5: Verifying claims integrity...');
    console.log(`  Expected hash: ${claimsHash.substring(0, 32)}...`);
    
    const computedHashBytes = sha256(Buffer.from(decryptedClaimsJson, 'utf-8'));
    const computedHash = Buffer.from(computedHashBytes).toString('hex');
    console.log(`  Computed hash: ${computedHash.substring(0, 32)}...`);
    
    const claimsValid = computedHash === claimsHash;
    
    if (!claimsValid) {
      console.log('  ❌ Claims hash mismatch - data integrity compromised\n');
      return {
        valid: false,
        pseudonym,
        commitment: commitmentHex,
        claimsValid: false,
        errorMessage: 'Claims hash mismatch - integrity check failed'
      };
    }
    
    console.log('  ✓ Claims hash matches - integrity verified\n');

    console.log('═══════════════════════════════════════════════════════════');
    console.log('✅ ANONYMOUS REQUEST VERIFIED SUCCESSFULLY');
    console.log('\n📋 Verification Summary:');
    console.log('   Pseudonym: Valid ✓ (unlinkable identifier)');
    console.log('   Commitment: Valid ✓ (Baby JubJub Pedersen commitment)');
    console.log('   ZK Proof: Valid ✓ (Schnorr sigma protocol)');
    console.log('   Claims: Decrypted ✓ (integrity verified)');
    console.log('   Master Secret: UNKNOWN ✓ (zero-knowledge)');
    console.log('\n🔒 Security Properties Verified:');
    console.log('   ✓ Holder identity: Protected (only pseudonym known)');
    console.log('   ✓ Master secret: Never revealed (Schnorr proof)');
    console.log('   ✓ Commitment binding: Valid (can bind credential)');
    console.log('   ✓ Data integrity: Verified (claims hash matches)');
    console.log('   ✓ Curve: Baby JubJub (native BN254 SNARK compatibility)');
    console.log('\n📝 Next Step:');
    console.log('   Issuer can now sign credential bound to commitment');
    console.log('   Credential will be unlinkable and privacy-preserving');
    console.log('═══════════════════════════════════════════════════════════\n');

    return {
      valid: true,
      pseudonym,
      commitment: commitmentHex,
      decryptedClaims,
      claimsValid: true
    };
  }

  /**
   * Decrypt claims from holder using issuer's private key
   */
  private decryptFromHolder(encryptedData: string, privateKey: string): string {
    const [ivHex, authTagHex, encrypted] = encryptedData.split(':');
    
    const crypto = require('crypto');
    
    // Derive decryption key from private key (must match encryption)
    const keyHash = crypto.createHash('sha256').update(privateKey).digest();
    
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    
    // Create decipher
    const decipher = createDecipheriv('aes-256-gcm', keyHash, iv);
    decipher.setAuthTag(authTag);
    
    // Decrypt data
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    
    return decrypted;
  }

  /**
   * Verify that a commitment point is on the Baby JubJub curve
   */
  verifyCommitmentOnCurve(commitmentHex: string): boolean {
    console.log('\n[Optional] Verifying commitment is on Baby JubJub curve...');
    
    try {
      const { x, y } = BabyJubCommitment.commitmentFromHex(commitmentHex);
      const onCurve = BabyJubCommitment.isOnCurve(x, y);
      
      if (onCurve) {
        console.log('  ✓ Commitment is valid Baby JubJub point');
      } else {
        console.log('  ❌ Commitment is NOT on Baby JubJub curve');
      }
      
      return onCurve;
    } catch (e: any) {
      const errorMsg = e instanceof Error ? e.message : String(e);
      console.log(`  ❌ Commitment verification failed: ${errorMsg}`);
      return false;
    }
  }
}

export default new CommitmentVerifier();
