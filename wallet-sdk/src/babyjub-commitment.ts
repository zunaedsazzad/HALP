/**
 * Baby JubJub Pedersen Commitment and Schnorr Proof
 * 
 * Implements Pedersen commitments on the Baby JubJub curve (embedded in BN254).
 * This allows:
 * - Lightweight Schnorr proofs at issuance (no SNARK needed)
 * - Native verification inside BN254 Groth16 circuits at authentication
 * - Single commitment for both BBS+ binding and SNARK verification
 * 
 * Baby JubJub is a twisted Edwards curve defined over the BN254 scalar field:
 *   a·x² + y² = 1 + d·x²·y²
 *   a = 168700, d = 168696
 *   Subgroup order l ≈ 2^251
 * 
 * Uses circomlibjs for exact compatibility with circomlib circuits.
 */

// @ts-ignore - circomlibjs has no type declarations
import { buildBabyjub, buildEddsa } from 'circomlibjs';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from 'crypto';

// BN254 scalar field order (same as the field Baby JubJub coordinates live in)
const BN254_FIELD_ORDER = BigInt('21888242871839275222246405745257275088548364400416034343698204186575808495617');

// Baby JubJub subgroup order
const BABYJUB_SUBGROUP_ORDER = BigInt('2736030358979909402780800718157159386076813972158567259200215660948447373041');

// Cached instances
let babyjubInstance: any = null;
let eddsaInstance: any = null;

/**
 * Initialize Baby JubJub curve from circomlibjs
 */
async function getBabyJub(): Promise<any> {
  if (!babyjubInstance) {
    babyjubInstance = await buildBabyjub();
  }
  return babyjubInstance;
}

/**
 * Initialize EdDSA (for Schnorr-like operations)
 */
async function getEddsa(): Promise<any> {
  if (!eddsaInstance) {
    eddsaInstance = await buildEddsa();
  }
  return eddsaInstance;
}

/**
 * Baby JubJub point representation
 */
export interface BabyJubPoint {
  x: bigint;
  y: bigint;
}

/**
 * Pedersen commitment data
 */
export interface BabyJubCommitmentData {
  /** Commitment point x-coordinate */
  Cx: bigint;
  /** Commitment point y-coordinate */
  Cy: bigint;
  /** Blinding factor (kept private) */
  blindingFactor: bigint;
}

/**
 * Schnorr proof of knowledge of commitment opening
 */
export interface BabyJubSchnorrProof {
  /** Commitment point (Cx, Cy) */
  Cx: bigint;
  Cy: bigint;
  /** Random commitment T = k_ms·G + k_r·H */
  Tx: bigint;
  Ty: bigint;
  /** Fiat-Shamir challenge */
  challenge: bigint;
  /** Response s_ms = k_ms + c·ms mod l */
  s_ms: bigint;
  /** Response s_r = k_r + c·r mod l */
  s_r: bigint;
  /** Nonce for replay protection */
  nonce: Uint8Array;
}

/**
 * Baby JubJub Pedersen Commitment Implementation
 * 
 * C = ms·G + r·H
 * where G is the standard Baby JubJub base point (BASE8)
 * and H is a deterministically derived independent generator.
 */
export class BabyJubCommitment {
  private static babyjub: any = null;
  private static F: any = null;
  private static initialized = false;
  private static initPromise: Promise<void> | null = null;

  // Generator points (set during init)
  private static G: any = null; // BASE8 point
  private static H: any = null; // Independent generator

  /**
   * Initialize Baby JubJub curve
   */
  static async init(): Promise<void> {
    if (this.initialized) return;

    if (!this.initPromise) {
      this.initPromise = (async () => {
        this.babyjub = await getBabyJub();
        this.F = this.babyjub.F;

        // G = BASE8 (standard Baby JubJub base point from circomlib)
        this.G = [
          this.F.e(BigInt('5299619240641551281634865583518297030282874472190772894086521144482721001553')),
          this.F.e(BigInt('16950150798460657717958625567821834550301663161624707787222815936182638968203'))
        ];

        // H = independently derived generator
        // Must match the BASE_H in halp-auth.circom exactly
        this.H = this.deriveGeneratorH();

        this.initialized = true;
      })();
    }

    await this.initPromise;
  }

  /**
   * Derive independent generator H using "nothing up my sleeve" approach.
   * Hashes a domain string and maps to a Baby JubJub point.
   * 
   * The specific coordinates must match BASE_H in halp-auth.circom.
   */
  private static deriveGeneratorH(): any[] {
    // Use a fixed "nothing up my sleeve" point
    // This is derived by: finding a point on Baby JubJub from a hash
    // The exact coordinates match the circuit's BASE_H constants
    const Hx = BigInt('17777552123799933955779906779655732241715742912184938656739573121738514868268');
    const Hy = BigInt('2626589144620713026669568689430873010625803728049924121243784502389097019475');
    return [this.F.e(Hx), this.F.e(Hy)];
  }

  /**
   * Ensure initialization
   */
  private static ensureInit(): void {
    if (!this.initialized) {
      throw new Error('BabyJubCommitment not initialized. Call BabyJubCommitment.init() first.');
    }
  }

  /**
   * Generate a random scalar in the Baby JubJub subgroup
   */
  static randomScalar(): bigint {
    const bytes = randomBytes(32);
    const scalar = BigInt('0x' + bytes.toString('hex'));
    return scalar % BABYJUB_SUBGROUP_ORDER;
  }

  /**
   * Scalar multiplication: scalar·point on Baby JubJub
   */
  private static mulPoint(point: any[], scalar: bigint): any[] {
    return this.babyjub.mulPointEscalar(point, scalar);
  }

  /**
   * Point addition on Baby JubJub
   */
  private static addPoints(p1: any[], p2: any[]): any[] {
    return this.babyjub.addPoint(p1, p2);
  }

  /**
   * Convert internal point to bigint coordinates
   */
  private static pointToBigInt(point: any[]): BabyJubPoint {
    return {
      x: this.F.toObject(point[0]),
      y: this.F.toObject(point[1])
    };
  }

  /**
   * Create Pedersen commitment: C = ms·G + r·H
   * 
   * @param masterSecret - Holder's master secret
   * @param blindingFactor - Optional blinding factor (generated if not provided)
   * @returns Commitment data with point coordinates and blinding factor
   */
  static createCommitment(
    masterSecret: bigint,
    blindingFactor?: bigint
  ): BabyJubCommitmentData {
    this.ensureInit();

    const r = blindingFactor || this.randomScalar();

    console.log('\n[Creating Baby JubJub Pedersen Commitment]');
    console.log('  Curve: Baby JubJub (embedded in BN254)');
    console.log('  Formula: C = ms·G + r·H');

    // C = ms·G + r·H
    const msG = this.mulPoint(this.G, masterSecret);
    const rH = this.mulPoint(this.H, r);
    const C = this.addPoints(msG, rH);
    const { x: Cx, y: Cy } = this.pointToBigInt(C);

    console.log(`  ✓ Commitment created: (${Cx.toString().substring(0, 20)}..., ${Cy.toString().substring(0, 20)}...)`);

    return { Cx, Cy, blindingFactor: r };
  }

  /**
   * Generate Schnorr proof of knowledge of commitment opening.
   * Proves knowledge of (ms, r) such that C = ms·G + r·H
   * Uses Fiat-Shamir transform for non-interactive proof.
   */
  static generateSchnorrProof(
    masterSecret: bigint,
    blindingFactor: bigint,
    Cx: bigint,
    Cy: bigint,
    context: Uint8Array
  ): BabyJubSchnorrProof {
    this.ensureInit();

    console.log('\n[Generating Baby JubJub Schnorr Proof]');
    console.log('  Protocol: Schnorr sigma protocol (Fiat-Shamir)');

    // Step 1: Commitment phase — random nonces
    const k_ms = this.randomScalar();
    const k_r = this.randomScalar();

    // T = k_ms·G + k_r·H
    const k_msG = this.mulPoint(this.G, k_ms);
    const k_rH = this.mulPoint(this.H, k_r);
    const T = this.addPoints(k_msG, k_rH);
    const { x: Tx, y: Ty } = this.pointToBigInt(T);

    // Step 2: Fiat-Shamir challenge
    const nonce = randomBytes(32);
    const challenge = this.computeChallenge(Cx, Cy, Tx, Ty, context, nonce);

    // Step 3: Responses
    // s_ms = k_ms + c·ms mod l
    const s_ms = (k_ms + ((challenge * masterSecret) % BABYJUB_SUBGROUP_ORDER)) % BABYJUB_SUBGROUP_ORDER;
    // s_r = k_r + c·r mod l
    const s_r = (k_r + ((challenge * blindingFactor) % BABYJUB_SUBGROUP_ORDER)) % BABYJUB_SUBGROUP_ORDER;

    console.log(`  ✓ Proof generated`);

    return { Cx, Cy, Tx, Ty, challenge, s_ms, s_r, nonce };
  }

  /**
   * Verify Schnorr proof of commitment opening.
   * 
   * Checks: s_ms·G + s_r·H == T + c·C
   */
  static verifySchnorrProof(
    proof: BabyJubSchnorrProof,
    context: Uint8Array
  ): boolean {
    this.ensureInit();

    console.log('\n[Verifying Baby JubJub Schnorr Proof]');

    try {
      // Step 1: Recompute challenge
      const challenge = this.computeChallenge(
        proof.Cx, proof.Cy,
        proof.Tx, proof.Ty,
        context, proof.nonce
      );

      // Check challenge matches
      if (challenge !== proof.challenge) {
        console.log('  ✗ Challenge mismatch');
        return false;
      }

      // Step 2: Verify: s_ms·G + s_r·H == T + c·C
      // Left side: s_ms·G + s_r·H
      const lhsG = this.mulPoint(this.G, proof.s_ms);
      const lhsH = this.mulPoint(this.H, proof.s_r);
      const lhs = this.addPoints(lhsG, lhsH);

      // Right side: T + c·C
      const T = [this.F.e(proof.Tx), this.F.e(proof.Ty)];
      const C = [this.F.e(proof.Cx), this.F.e(proof.Cy)];
      const cC = this.mulPoint(C, proof.challenge);
      const rhs = this.addPoints(T, cC);

      // Compare
      const lhsPoint = this.pointToBigInt(lhs);
      const rhsPoint = this.pointToBigInt(rhs);

      const isValid = lhsPoint.x === rhsPoint.x && lhsPoint.y === rhsPoint.y;

      if (isValid) {
        console.log('  ✓ Schnorr proof is VALID');
      } else {
        console.log('  ✗ Schnorr proof is INVALID');
      }

      return isValid;
    } catch (error) {
      console.error('  ✗ Proof verification error:', error);
      return false;
    }
  }

  /**
   * Compute Fiat-Shamir challenge from commitment, proof commitment, and context
   */
  private static computeChallenge(
    Cx: bigint, Cy: bigint,
    Tx: bigint, Ty: bigint,
    context: Uint8Array,
    nonce: Uint8Array
  ): bigint {
    const parts = [
      Buffer.from('HALP_BABYJUB_SCHNORR_V1', 'utf-8'),
      Buffer.from(Cx.toString(16).padStart(64, '0'), 'hex'),
      Buffer.from(Cy.toString(16).padStart(64, '0'), 'hex'),
      Buffer.from(Tx.toString(16).padStart(64, '0'), 'hex'),
      Buffer.from(Ty.toString(16).padStart(64, '0'), 'hex'),
      Buffer.from(context),
      Buffer.from(nonce)
    ];
    const combined = Buffer.concat(parts);
    const digest = sha256(combined);
    const scalar = BigInt('0x' + Buffer.from(digest).toString('hex'));
    return scalar % BABYJUB_SUBGROUP_ORDER;
  }

  /**
   * Serialize commitment to hex string (Cx || Cy, 64 bytes total)
   * This format is used as the BBS+ signed message at index 0
   */
  static commitmentToHex(Cx: bigint, Cy: bigint): string {
    const xHex = Cx.toString(16).padStart(64, '0');
    const yHex = Cy.toString(16).padStart(64, '0');
    return xHex + yHex;
  }

  /**
   * Deserialize commitment from hex string
   */
  static commitmentFromHex(hex: string): BabyJubPoint {
    if (hex.length !== 128) {
      throw new Error(`Invalid commitment hex length: ${hex.length} (expected 128)`);
    }
    return {
      x: BigInt('0x' + hex.substring(0, 64)),
      y: BigInt('0x' + hex.substring(64, 128))
    };
  }

  /**
   * Get generator point G (Baby JubJub BASE8)
   */
  static getGeneratorG(): BabyJubPoint {
    this.ensureInit();
    return this.pointToBigInt(this.G);
  }

  /**
   * Get generator point H (independent blinding generator)
   */
  static getGeneratorH(): BabyJubPoint {
    this.ensureInit();
    return this.pointToBigInt(this.H);
  }

  /**
   * Check if a point is on the Baby JubJub curve
   */
  static isOnCurve(x: bigint, y: bigint): boolean {
    this.ensureInit();
    try {
      const point = [this.F.e(x), this.F.e(y)];
      return this.babyjub.inCurve(point);
    } catch {
      return false;
    }
  }
}

export default BabyJubCommitment;
