/**
 * Cryptographic Utilities
 * Provides low-level cryptographic primitives for commitment schemes
 * 
 * NOTE: FieldOperations uses the BLS12-381 scalar field q: the field of the Groth16 circuit
 * (compiled with --prime bls12381) and of BBS (Leg A). Until 2026-12 it was BN254 Fr
 * (docs/leg-b-curve-migration.md). The G1Operations helpers below are not used by the login
 * (the D-link of groth16-committed.ts / auth-orchestrator.ts does its own G1 arithmetic).
 */

import { bls12_381 } from '@noble/curves/bls12-381.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from 'crypto';

// BLS12-381 G1 point operations (used only for BBS+ key management, not commitments)
const G1 = bls12_381.G1;
const G1Point = G1.Point;

// Type for G1 points
type G1PointType = typeof G1Point.BASE;

/**
 * Field Operations (BLS12-381 scalar field q ≈ 2^254.86)
 *
 * The master secret, Poseidon inputs/outputs and the SNARK's public inputs live in this
 * field because the Groth16 circuit runs on BLS12-381, whose scalar field is also the BBS+
 * message field.
 */
export class FieldOperations {
  // BLS12-381 Fr: the field of the Groth16 circuit, the BBS+ messages and Poseidon
  static readonly FIELD_MODULUS: bigint = bls12_381.fields.Fr.ORDER;

  /**
   * The master secret is uniform mod q (decided 2026-12-26, A1 migration; docs/a1-migration.md).
   *
   * ms is a BBS+ message (Leg A), the committed public input of the Groth16 proof
   * (groth16-committed.ts: D = ms·IC_ms + v·δ1) and the Poseidon input of the pseudonym and the
   * nullifier. All three live in the same field, the BLS12-381 scalar field q, so ms needs no
   * bound below q. (The 128-bit bound of 2026-08 → 2026-12 existed only for Leg C, the cross-group
   * proof into Jubjub, which is gone.)
   *
   * ms is never published as a raw discrete-log exponent: D is perfectly hiding, and the
   * pseudonym and nullifier are Poseidon outputs. A full-size secret gives ~2^127 Grover work per
   * holder against a quantum adversary who holds the nullifier (docs/pq-claim.md §1); a secret
   * minted under the old 128-bit rule keeps ~2^64 until it is re-issued.
   *
   * MS_BITS_FULL and MS_BITS_LEGACY are the values of the `msBits` tag stored with a secret
   * (master-secret-manager.ts): new secrets get MS_BITS_FULL; secrets stored as MS_BITS_LEGACY are
   * still accepted when they are below 2^128.
   */
  static readonly MS_BITS_FULL = 255;
  static readonly MS_BITS_LEGACY = 128;

  /**
   * Generate a random scalar in the field Fr.
   *
   * 48 random bytes reduced mod q: the bias is below 2^-128. (32 bytes mod q ≈ 2^254.86 would
   * make the smallest ~21% of values, those below 2^256 − 2q, half again as likely as the rest.)
   */
  static randomScalar(): bigint {
    const bytes = randomBytes(48);
    const scalar = BigInt('0x' + bytes.toString('hex'));
    return scalar % this.FIELD_MODULUS;
  }

  /** Generate a random master secret, uniform mod q (48 random bytes mod q, as randomScalar: bias < 2^-128). */
  static randomMasterSecret(): bigint {
    return this.randomScalar();
  }

  /** True iff `ms` is a valid master secret: 0 <= ms < q. */
  static isValidMasterSecret(ms: bigint): boolean {
    return typeof ms === 'bigint' && ms >= 0n && ms < this.FIELD_MODULUS;
  }

  /**
   * Throw unless `ms` is in range. Used at every boundary where a secret enters the system from
   * storage, an import or the caller. The message carries no information about the value.
   */
  static assertMasterSecret(ms: bigint, where: string): void {
    if (!this.isValidMasterSecret(ms)) {
      throw new Error(`${where}: master secret must satisfy 0 <= ms < q (the BLS12-381 scalar field)`);
    }
  }

  /**
   * Convert bigint to bytes (big-endian, 32 bytes)
   */
  static scalarToBytes(scalar: bigint): Uint8Array {
    const hex = scalar.toString(16).padStart(64, '0');
    return Uint8Array.from(Buffer.from(hex, 'hex'));
  }

  /**
   * Convert bytes to bigint
   */
  static bytesToScalar(bytes: Uint8Array): bigint {
    return BigInt('0x' + Buffer.from(bytes).toString('hex')) % this.FIELD_MODULUS;
  }

  /**
   * Modular addition
   */
  static addMod(a: bigint, b: bigint): bigint {
    return (a + b) % this.FIELD_MODULUS;
  }

  /**
   * Modular multiplication
   */
  static mulMod(a: bigint, b: bigint): bigint {
    return (a * b) % this.FIELD_MODULUS;
  }
}

/**
 * G1 Point Operations (BLS12-381)
 */
export class G1Operations {
  /**
   * Get the G1 generator point
   */
  static getGenerator(): G1PointType {
    return G1Point.BASE;
  }

  /**
   * Scalar multiplication: point * scalar
   */
  static multiply(
    point: G1PointType,
    scalar: bigint
  ): G1PointType {
    return point.multiply(scalar);
  }

  /**
   * Point addition
   */
  static add(
    point1: G1PointType,
    point2: G1PointType
  ): G1PointType {
    return point1.add(point2);
  }

  /**
   * Point negation
   */
  static negate(
    point: G1PointType
  ): G1PointType {
    return point.negate();
  }

  /**
   * Serialize G1 point to hex string
   */
  static serialize(point: G1PointType): Uint8Array {
    const hex = point.toHex(true); // Compressed
    return Uint8Array.from(Buffer.from(hex, 'hex'));
  }

  /**
   * Deserialize G1 point from bytes or hex string
   */
  static deserialize(bytes: Uint8Array | string): G1PointType {
    const hex = typeof bytes === 'string' ? bytes : Buffer.from(bytes).toString('hex');
    return G1Point.fromHex(hex);
  }

  /**
   * Hash arbitrary data to a G1 point (hash-to-curve)
   */
  static hashToCurve(data: string | Uint8Array): G1PointType {
    const dataBytes = typeof data === 'string' ? Buffer.from(data, 'utf-8') : data;
    return bls12_381.G1.hashToCurve(dataBytes, {
      DST: 'BBS_COMMITMENT_HALP_V1',
    });
  }

  // Plan Phase 1c: deriveNymKey / derivePseudonym (the legacy G1 "base pseudonym" H(ms)·G1) are
  // removed. Nothing used them for login, and a per-holder G1 point is an unneeded handle on ms.
  // Per-verifier pseudonyms come from Poseidon (Leg B) and, later, the CFRG pseudonym (Phase 3).
}

// Export G1PointType type
export type { G1PointType as G1Point };

/**
 * Hash Functions for Fiat-Shamir Transform
 */
export class HashOperations {
  /**
   * Compute challenge for zero-knowledge proofs using Fiat-Shamir
   */
  static computeChallenge(
    commitment: Uint8Array,
    T: Uint8Array,
    context: Uint8Array,
    nonce: Uint8Array
  ): bigint {
    const parts = [
      Buffer.from('BBS_COMMITMENT_CHALLENGE_V1', 'utf-8'),
      Buffer.from(commitment),
      Buffer.from(T),
      Buffer.from(context),
      Buffer.from(nonce)
    ];
    const combined = Buffer.concat(parts);
    const digest = sha256(combined);
    return FieldOperations.bytesToScalar(digest);
  }

  /**
   * Hash data to create context string
   */
  static createContext(did: string, schemaId: string, nonce: Uint8Array): Uint8Array {
    const parts = [
      Buffer.from(did, 'utf-8'),
      Buffer.from(schemaId, 'utf-8'),
      Buffer.from(nonce)
    ];
    const combined = Buffer.concat(parts);
    return sha256(combined);
  }

  /**
   * Encode attribute to field element
   */
  static encodeAttribute(value: string | number | boolean): bigint {
    let dataBytes: Uint8Array;

    if (typeof value === 'string') {
      // Hash string to field element
      const hash = sha256(Buffer.from(value, 'utf-8'));
      dataBytes = hash;
    } else if (typeof value === 'number') {
      // Convert number to bigint
      return BigInt(Math.floor(value)) % FieldOperations.FIELD_MODULUS;
    } else if (typeof value === 'boolean') {
      // Boolean: 1 for true, 0 for false
      return BigInt(value ? 1 : 0);
    } else {
      throw new Error(`Unsupported attribute type: ${typeof value}`);
    }

    return FieldOperations.bytesToScalar(dataBytes);
  }
}

/**
 * Utility functions
 */
export class CryptoUtils {
  /**
   * Generate cryptographically secure random bytes
   */
  static randomBytes(length: number): Uint8Array {
    return randomBytes(length);
  }

  /**
   * Convert hex string to Uint8Array
   */
  static hexToBytes(hex: string): Uint8Array {
    return Uint8Array.from(Buffer.from(hex, 'hex'));
  }

  /**
   * Convert Uint8Array to hex string
   */
  static bytesToHex(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString('hex');
  }

  /**
   * Constant-time comparison
   */
  static constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    
    let result = 0;
    for (let i = 0; i < a.length; i++) {
      result |= a[i] ^ b[i];
    }
    return result === 0;
  }
}
