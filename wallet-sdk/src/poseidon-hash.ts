/**
 * Poseidon Hash Implementation for HALP Authentication
 * 
 * Uses circomlibjs to ensure exact compatibility with circomlib circuits.
 * This is critical for ZK-SNARK proof generation.
 */

import { FieldOperations, CryptoUtils } from './crypto-utils';
import { canonicalizeDomain } from './domain';
// @ts-ignore - circomlibjs has no type declarations
import { buildPoseidon } from 'circomlibjs';

// Cached Poseidon instance
let poseidonInstance: any = null;

/**
 * Initialize Poseidon hash function from circomlibjs
 */
async function getPoseidon(): Promise<any> {
  if (!poseidonInstance) {
    poseidonInstance = await buildPoseidon();
  }
  return poseidonInstance;
}

/**
 * Poseidon Hash Functions
 * Uses circomlibjs for exact circuit compatibility
 */
export class PoseidonHash {
  private static poseidon: any = null;
  private static initialized = false;
  private static initPromise: Promise<void> | null = null;

  /**
   * Ensure Poseidon is initialized (call this before using hash functions)
   */
  static async init(): Promise<void> {
    if (this.initialized) return;
    
    if (!this.initPromise) {
      this.initPromise = (async () => {
        this.poseidon = await buildPoseidon();
        this.initialized = true;
      })();
    }
    
    await this.initPromise;
  }

  /**
   * Get or initialize Poseidon
   */
  private static async getPoseidon(): Promise<any> {
    if (!this.initialized) {
      await this.init();
    }
    return this.poseidon;
  }

  /**
   * Hash two field elements (synchronous - requires prior init)
   * H(a, b) - most common usage
   */
  static hash2(a: bigint, b: bigint): bigint {
    if (!this.poseidon) {
      throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
    }
    const F = this.poseidon.F;
    const result = this.poseidon([F.e(a), F.e(b)]);
    return F.toObject(result);
  }
  
  /**
   * Derive the static per-domain nullifier: Nf = Poseidon(ms, domainHash) mod 2^252.
   *
   * MUST be the single source of truth for nullifier derivation — halp-auth.circom
   * constrains the public `nullifier` signal to the low 252 bits of the Poseidon output
   * (see the Num2Bits_strict mask there), because the indexed-tree ordering uses
   * circomlib's LessThan(252), which is unsound for wider inputs. A caller that uses a
   * raw hash2() here will produce a witness the circuit rejects.
   */
  static deriveNullifier(masterSecret: bigint, domainHash: bigint): bigint {
    return FieldOperations.maskNullifier(this.hash2(masterSecret, domainHash));
  }

  /** circomlibjs Poseidon takes at most 16 inputs, so a domain is at most 16 chunks of 31 bytes. */
  static readonly DOMAIN_MAX_BYTES = 16 * 31;

  /**
   * Field elements of an ALREADY-CANONICAL domain string. No canonicalization happens here;
   * use domainHash. UTF-8 bytes in 31-byte chunks, each left-aligned in
   * 32 bytes (zero-padded on the right) and read big-endian, reduced mod p_BN254.
   */
  static domainChunks(domain: string): bigint[] {
    const bytes = Buffer.from(domain, 'utf-8');
    if (bytes.length === 0) throw new Error('domainHash: empty domain');
    if (bytes.length > this.DOMAIN_MAX_BYTES) {
      throw new Error(`domainHash: domain is ${bytes.length} bytes, max ${this.DOMAIN_MAX_BYTES}`);
    }
    const out: bigint[] = [];
    for (let i = 0; i < bytes.length; i += 31) {
      const padded = new Uint8Array(32);
      padded.set(bytes.subarray(i, Math.min(i + 31, bytes.length)), 0);
      out.push(FieldOperations.bytesToScalar(padded));
    }
    return out;
  }

  /**
   * The canonical domainHash = Poseidon(domainChunks(domain)): one Poseidon call over every
   * chunk, even when there is only one. This is the value the circuit takes as its PUBLIC
   * `domainHash` input. The wallet derives P and Nf from it, and the verifier recomputes it
   * from its OWN domain and rejects any proof whose public signal or Fiat–Shamir transcript
   * differs (G-11). Wallet and verifier must hash the same string; no normalization
   * (case, trailing dot) is applied here.
   *
   * Do not use hashString() for this: for domains of 31 bytes or less it returns the raw
   * chunk without hashing, so it disagrees with this function.
   */
  static domainHash(domain: string): bigint {
    // Canonicalized first (domain.ts, G-12): "BANK.example", "bank.example." and
    // "https://bank.example:443" hash alike, and an invalid domain throws.
    return this.hashMany(this.domainChunks(canonicalizeDomain(domain)));
  }

  /** Async version of domainHash (auto-initializes). */
  static async domainHashAsync(domain: string): Promise<bigint> {
    await this.init();
    return this.domainHash(domain);
  }

  /**
   * Hash three field elements (synchronous - requires prior init)
   * H(a, b, c)
   */
  static hash3(a: bigint, b: bigint, c: bigint): bigint {
    if (!this.poseidon) {
      throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
    }
    const F = this.poseidon.F;
    const result = this.poseidon([F.e(a), F.e(b), F.e(c)]);
    return F.toObject(result);
  }

  /**
   * Async version of hash2 (auto-initializes)
   */
  static async hash2Async(a: bigint, b: bigint): Promise<bigint> {
    const poseidon = await this.getPoseidon();
    const F = poseidon.F;
    const result = poseidon([F.e(a), F.e(b)]);
    return F.toObject(result);
  }

  /**
   * Async version of hash3 (auto-initializes)
   */
  static async hash3Async(a: bigint, b: bigint, c: bigint): Promise<bigint> {
    const poseidon = await this.getPoseidon();
    const F = poseidon.F;
    const result = poseidon([F.e(a), F.e(b), F.e(c)]);
    return F.toObject(result);
  }

  /**
   * Hash variable number of field elements
   */
  static hashMany(inputs: bigint[]): bigint {
    if (!this.poseidon) {
      throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
    }
    if (inputs.length === 0) {
      return 0n;
    }
    const F = this.poseidon.F;
    const result = this.poseidon(inputs.map(i => F.e(i)));
    return F.toObject(result);
  }

  /**
   * Async version of hashMany (auto-initializes)
   */
  static async hashManyAsync(inputs: bigint[]): Promise<bigint> {
    const poseidon = await this.getPoseidon();
    if (inputs.length === 0) {
      return 0n;
    }
    const F = poseidon.F;
    const result = poseidon(inputs.map(i => F.e(i)));
    return F.toObject(result);
  }
  
  /**
   * Hash arbitrary byte data into a single Poseidon field element.
   * 
   * Splits data into 31-byte chunks (fitting BN128/BLS12-381 field),
   * then iteratively hashes in batches of up to 15 elements
   * (Merkle-Damgård style) until a single field element remains.
   * 
   * This is used for the BBS+ proof fingerprint binding — the same
   * function must be used by both the wallet (proof generation) and
   * the verifier (proof verification) to produce matching fingerprints.
   */
  static hashBytes(data: Uint8Array): bigint {
    if (!this.poseidon) {
      throw new Error('PoseidonHash not initialized. Call PoseidonHash.init() first.');
    }

    if (data.length === 0) {
      return 0n;
    }

    // Split bytes into 31-byte chunks (to fit in field element without overflow)
    let elements: bigint[] = [];
    for (let i = 0; i < data.length; i += 31) {
      const chunk = data.slice(i, Math.min(i + 31, data.length));
      const padded = new Uint8Array(32);
      padded.set(chunk, 0);
      elements.push(FieldOperations.bytesToScalar(padded));
    }

    // Iteratively hash in batches of up to 15 elements
    // (circomlibjs Poseidon supports up to 16 inputs; we use 15 for safety)
    const BATCH_SIZE = 15;
    while (elements.length > 1) {
      const nextLevel: bigint[] = [];
      for (let i = 0; i < elements.length; i += BATCH_SIZE) {
        const batch = elements.slice(i, Math.min(i + BATCH_SIZE, elements.length));
        if (batch.length === 1) {
          nextLevel.push(batch[0]);
        } else {
          nextLevel.push(this.hashMany(batch));
        }
      }
      elements = nextLevel;
    }

    return elements[0];
  }

  
  /**
   * Hash a string to a field element. NOT the domain hash: use domainHash() for that
   * (this returns the unhashed chunk for strings of 31 bytes or less).
   */
  static hashString(str: string): bigint {
    const bytes = Buffer.from(str, 'utf-8');
    return this.hashBytes(bytes);
  }

  /**
   * Async version of hashString
   */
  static async hashStringAsync(str: string): Promise<bigint> {
    await this.init();
    return this.hashString(str);
  }
  
  /**
   * Convert field element to hex string
   */
  static toHex(value: bigint): string {
    return CryptoUtils.bytesToHex(FieldOperations.scalarToBytes(value));
  }
  
  /**
   * Convert hex string to field element
   */
  static fromHex(hex: string): bigint {
    return FieldOperations.bytesToScalar(CryptoUtils.hexToBytes(hex));
  }
}

export default PoseidonHash;
