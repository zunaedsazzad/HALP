/**
 * Poseidon over the BLS12-381 scalar field q, for HALP.
 *
 * halp-auth.circom (compiled with --prime bls12381) hashes with the vendored circomlib fork's
 * Poseidon (circuits/vendor/circomlib-bls12381). This module computes the same function with
 * @noble/curves' `poseidon` and the constants that circuits/scripts/gen-poseidon-constants.mjs
 * generates (poseidon-constants-bls12381.ts; the circuit gets the same constants in circomlib's
 * optimized layout). Convention is circomlib's: state = [0, ...inputs], output state[0], with
 * 1..16 inputs (widths t = 2..17).
 *
 * Every off-circuit Poseidon value — pseudonym, nullifier, domain hash, the registry's indexed
 * tree — comes from here, so wallet, verifier and registry agree with the circuit.
 * test/poseidon-bls12381.test.mjs checks the authors' x5_255_3 / x5_255_5 vectors and the KATs;
 * test/circuit-bounds.test.mjs checks agreement with the circuit's witness generator.
 *
 * Until 2026-12 this was circomlibjs's BN254 Poseidon (docs/leg-b-curve-migration.md §2, §4.2).
 */

import { bls12_381 } from '@noble/curves/bls12-381.js';
import { poseidon } from '@noble/curves/abstract/poseidon.js';
import { FieldOperations, CryptoUtils } from './crypto-utils';
import { IdScope, assertDay, canonicalizeDomain } from './domain';
import {
  POSEIDON_CONSTANTS,
  POSEIDON_FIELD_MODULUS,
  POSEIDON_ROUNDS_FULL,
  POSEIDON_SBOX_POWER,
} from './poseidon-constants-bls12381';

const Fr = bls12_381.fields.Fr;
if (Fr.ORDER !== POSEIDON_FIELD_MODULUS || FieldOperations.FIELD_MODULUS !== POSEIDON_FIELD_MODULUS) {
  throw new Error('poseidon-hash: the Poseidon constants, FieldOperations and BLS12-381 Fr disagree on the field');
}

/** Most inputs one Poseidon call takes (circomlib's limit; constants exist for t = 2..17). */
export const POSEIDON_MAX_INPUTS = 16;

type Permutation = (state: bigint[]) => bigint[];
const permutations = new Map<number, Permutation>();

function permutation(t: number): Permutation {
  let p = permutations.get(t);
  if (!p) {
    const k = POSEIDON_CONSTANTS[t];
    if (!k) throw new Error(`Poseidon: no constants for state width ${t}`);
    p = poseidon({
      Fp: Fr,
      t,
      roundsFull: POSEIDON_ROUNDS_FULL,
      roundsPartial: k.roundsPartial,
      sboxPower: POSEIDON_SBOX_POWER,
      mds: k.mds.map((row) => [...row]),
      roundConstants: k.roundConstants.map((row) => [...row]),
    });
    permutations.set(t, p);
  }
  return p;
}

/**
 * Poseidon(inputs) over q: circomlib's `Poseidon(n)` for n = inputs.length in 1..16.
 * Inputs are reduced mod q (negative values included), as circomlibjs's `F.e` did.
 */
export function poseidonHash(inputs: readonly bigint[]): bigint {
  const n = inputs.length;
  if (n < 1 || n > POSEIDON_MAX_INPUTS) {
    throw new Error(`Poseidon: ${n} inputs, expected 1..${POSEIDON_MAX_INPUTS}`);
  }
  const state: bigint[] = [0n];
  for (const x of inputs) {
    if (typeof x !== 'bigint') throw new TypeError('Poseidon: inputs must be bigints');
    state.push(Fr.create(x));
  }
  return permutation(n + 1)(state)[0];
}

/**
 * Poseidon Hash Functions. The API predates the BLS12-381 port; the hash is now synchronous,
 * so init() only exists for callers that still await it.
 */
export class PoseidonHash {
  /** Kept for compatibility: nothing to initialize any more. */
  static async init(): Promise<void> {}

  /** H(a, b) — the most common usage. */
  static hash2(a: bigint, b: bigint): bigint {
    return poseidonHash([a, b]);
  }

  /**
   * Derive the static per-domain nullifier: Nf = Poseidon(ms, domainHash), a field element.
   *
   * MUST be the single source of truth for nullifier derivation — halp-auth.circom constrains
   * the public `nullifier` signal to exactly this value. (Until 2026-12-23 it was the low 252
   * bits, which the ban tree's ordering needed; those nullifiers no longer match.)
   */
  static deriveNullifier(masterSecret: bigint, domainHash: bigint): bigint {
    return this.hash2(masterSecret, domainHash);
  }

  /** Poseidon takes at most 16 inputs, so a domain is at most 16 chunks of 31 bytes. */
  static readonly DOMAIN_MAX_BYTES = POSEIDON_MAX_INPUTS * 31;

  /**
   * Field elements of an ALREADY-CANONICAL domain string. No canonicalization happens here;
   * use domainHash. UTF-8 bytes in 31-byte chunks, each left-aligned in 32 bytes
   * (zero-padded on the right) and read big-endian, reduced mod q. The map from chunk to
   * field element stays injective: two chunks that collide mod q would differ by a multiple
   * of q that is also a multiple of 256, and no such multiple is below 2^256.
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

  /** Async version of domainHash. */
  static async domainHashAsync(domain: string): Promise<bigint> {
    return this.domainHash(domain);
  }

  /**
   * TAG_DAILY = the ASCII text "HALP_DAILY_V1" read as a big-endian number, about 2^102.
   *
   * It separates contextHash from domainHash. domainHash of a 63–93 byte domain is also a Poseidon
   * of 3 inputs, so its first input must never be the tag: every chunk of a canonical domain is at
   * least 0x74·2^248 − q ≈ 2^244.2 after the reduction mod q (domainChunks), far above the tag.
   * Argument: docs/daily-ids.md §3; test/daily-ids.test.ts.
   */
  static readonly TAG_DAILY = BigInt('0x' + Buffer.from('HALP_DAILY_V1', 'ascii').toString('hex'));

  /**
   * contextHash = Poseidon(TAG_DAILY, domainHash(domain), day): what a DAILY login uses wherever a
   * permanent login uses domainHash (P, Nf, the transcript, the circuit's public `domainHash`).
   * day = whole UTC days since 1970-01-01 (domain.ts utcDay). domainHash itself is unchanged:
   * changing it would change every permanent Nf and lose every ban.
   */
  static contextHash(domain: string, day: number): bigint {
    assertDay(day);
    return this.hash3(this.TAG_DAILY, this.domainHash(domain), BigInt(day));
  }

  /** The value a login of this ID type uses as `domainHash`. Wallet and verifier both call this. */
  static scopeHash(domain: string, idScope: IdScope, day?: number): bigint {
    if (idScope === 'daily') return this.contextHash(domain, day as number);
    if (idScope !== 'permanent') throw new Error('scopeHash: idScope must be "permanent" or "daily"');
    if (day !== undefined) throw new Error('scopeHash: a permanent ID has no day');
    return this.domainHash(domain);
  }

  /** H(a, b, c). */
  static hash3(a: bigint, b: bigint, c: bigint): bigint {
    return poseidonHash([a, b, c]);
  }

  /** Async version of hash2. */
  static async hash2Async(a: bigint, b: bigint): Promise<bigint> {
    return this.hash2(a, b);
  }

  /** Async version of hash3. */
  static async hash3Async(a: bigint, b: bigint, c: bigint): Promise<bigint> {
    return this.hash3(a, b, c);
  }

  /** Hash 1..16 field elements; an empty list hashes to 0 (as before the port). */
  static hashMany(inputs: bigint[]): bigint {
    if (inputs.length === 0) {
      return 0n;
    }
    return poseidonHash(inputs);
  }

  /** Async version of hashMany. */
  static async hashManyAsync(inputs: bigint[]): Promise<bigint> {
    return this.hashMany(inputs);
  }

  /**
   * Hash arbitrary byte data into a single Poseidon field element.
   *
   * Splits data into 31-byte chunks (each fits below q), then iteratively hashes in
   * batches of up to 15 elements (Merkle-Damgård style) until a single field element
   * remains.
   *
   * This is used for the BBS+ proof fingerprint binding — the same
   * function must be used by both the wallet (proof generation) and
   * the verifier (proof verification) to produce matching fingerprints.
   */
  static hashBytes(data: Uint8Array): bigint {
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

    // Iteratively hash in batches of up to 15 elements (Poseidon takes at most 16)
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

  /** Async version of hashString. */
  static async hashStringAsync(str: string): Promise<bigint> {
    return this.hashString(str);
  }

  /** Convert field element to hex string (64 hex digits). */
  static toHex(value: bigint): string {
    return CryptoUtils.bytesToHex(FieldOperations.scalarToBytes(value));
  }

  /** Convert hex string to field element (reduced mod q). */
  static fromHex(hex: string): bigint {
    return FieldOperations.bytesToScalar(CryptoUtils.hexToBytes(hex));
  }
}

export default PoseidonHash;
