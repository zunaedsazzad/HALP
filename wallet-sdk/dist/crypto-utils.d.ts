/**
 * Cryptographic Utilities
 * Provides low-level cryptographic primitives for commitment schemes
 *
 * NOTE: FieldOperations now uses BN254 Fr (the scalar field for Groth16 / Baby JubJub).
 * BLS12-381 G1 operations are retained for BBS+ signature key management but are
 * NOT used for Pedersen commitments (those now use Baby JubJub via babyjub-commitment.ts).
 */
declare const G1Point: import("@noble/curves/abstract/weierstrass").WeierstrassPointCons<bigint>;
type G1PointType = typeof G1Point.BASE;
/**
 * Field Operations (BN254 scalar field)
 *
 * The master secret and all commitment-related scalars live in this field
 * because Baby JubJub is embedded in BN254 and the Groth16 circuit runs on BN254.
 */
export declare class FieldOperations {
    static readonly FIELD_MODULUS: bigint;
    /**
     * Bit length of the master secret: ms < 2^128.
     *
     * This is the parameter `t` of Leg C (crossgroup-bounded.ts, PARAMS_DEFAULT). Bounding
     * `ms` well below both group orders is what lets a single Schnorr response z = k + c·ms
     * be well-defined in BLS12-381 (r ≈ 2^254.86) and Baby JubJub (ℓ ≈ 2^250.60) at once,
     * which replaces the 250 per-bit OR-proofs of the earlier construction — the difference
     * between ~13.7 s / 97.8 KiB and ~12 ms / 844 B. See crossgroup-bounded.ts for the
     * no-wrap, extraction and soundness conditions the value has to satisfy.
     *
     * 128 bits costs nothing at the security level the system actually provides: BLS12-381
     * gives ~126-bit security, and every use of `ms` here is either inside a perfectly
     * hiding Pedersen commitment (C_bj, P_bls) or under a hash (Poseidon pseudonym and
     * nullifier, 2^128 preimage resistance).
     *
     * The one thing that would break that argument is publishing `ms` as a raw discrete-log
     * exponent: Pollard kangaroo recovers a 128-bit exponent from ms·G in ~2^64 operations.
     * master-secret-manager.ts therefore derives a full-width key for its pseudonyms rather
     * than exponentiating by `ms` directly. Keep it that way.
     *
     * halp-auth.circom range-checks masterSecret with Num2Bits(129), so the circuit and this
     * bound agree; a witness ≥ 2^129 is rejected there rather than aliasing mod ℓ_bj.
     */
    static readonly MS_BITS = 128;
    static readonly MS_BOUND: bigint;
    /**
     * Bit width of the nullifier.
     *
     * halp-auth.circom's NonMembershipProof orders nullifiers with circomlib's
     * LessThan(252), which is only sound for inputs < 2^252 (and circomlib asserts n <= 252,
     * so a wider comparator is not available). Poseidon outputs are uniform on [0, r) with
     * r ≈ 2^253.5, so the raw hash overflows the comparator ~67% of the time. The circuit
     * therefore constrains the public nullifier to the low 252 bits of the hash, and every
     * TypeScript derivation must apply the identical mask.
     */
    static readonly NULLIFIER_BITS = 252;
    static readonly NULLIFIER_MASK: bigint;
    /**
     * Generate a random scalar in the field Fr
     */
    static randomScalar(): bigint;
    /**
     * Generate a random master secret, uniform on [0, 2^MS_BITS).
     *
     * Masking is exact — unlike a modular reduction, it introduces no bias.
     * See MS_BITS for why the bound is required.
     */
    static randomMasterSecret(): bigint;
    /** True iff `ms` is a valid master secret at the current bound. */
    static isValidMasterSecret(ms: bigint): boolean;
    /**
     * Throw unless `ms` is in range. Used at every boundary where a secret enters the
     * system from storage or the wire — an out-of-range value would otherwise surface
     * much later, as an unexplained Leg C failure.
     */
    static assertMasterSecret(ms: bigint, where: string): void;
    /** Reduce a Poseidon nullifier to the 252-bit value the circuit constrains. */
    static maskNullifier(nullifier: bigint): bigint;
    /**
     * Convert bigint to bytes (big-endian, 32 bytes)
     */
    static scalarToBytes(scalar: bigint): Uint8Array;
    /**
     * Convert bytes to bigint
     */
    static bytesToScalar(bytes: Uint8Array): bigint;
    /**
     * Modular addition
     */
    static addMod(a: bigint, b: bigint): bigint;
    /**
     * Modular multiplication
     */
    static mulMod(a: bigint, b: bigint): bigint;
}
/**
 * G1 Point Operations (BLS12-381)
 */
export declare class G1Operations {
    /**
     * Get the G1 generator point
     */
    static getGenerator(): G1PointType;
    /**
     * Scalar multiplication: point * scalar
     */
    static multiply(point: G1PointType, scalar: bigint): G1PointType;
    /**
     * Point addition
     */
    static add(point1: G1PointType, point2: G1PointType): G1PointType;
    /**
     * Point negation
     */
    static negate(point: G1PointType): G1PointType;
    /**
     * Serialize G1 point to hex string
     */
    static serialize(point: G1PointType): Uint8Array;
    /**
     * Deserialize G1 point from bytes or hex string
     */
    static deserialize(bytes: Uint8Array | string): G1PointType;
    /**
     * Hash arbitrary data to a G1 point (hash-to-curve)
     */
    static hashToCurve(data: string | Uint8Array): G1PointType;
    /**
     * Derive the full-width scalar used as the exponent of a published pseudonym.
     *
     * `ms` itself must NEVER be used here. A pseudonym is a group element handed to a
     * relying party in the clear, and Pollard's kangaroo recovers an exponent known to
     * lie in a 2^t interval in ~2^(t/2) operations — 2^64 at the 128-bit bound this
     * system uses for `ms`. Hashing first restores a uniform exponent over the whole
     * scalar field, so recovering it costs ~2^126 as intended.
     *
     * Binding the context into the hash also gives each context its OWN exponent. A single
     * shared exponent is not an outright break on BLS12-381 — deciding whether
     * Nym_i = ms·H2C(ctx_i) share an exponent is the co-DDH problem, hard in a Type-3
     * pairing with no efficient G1→G2 map — but it makes cross-context unlinkability rest
     * on that assumption, and it makes every pseudonym of a holder confirmable at once
     * from a single G2 witness of the exponent. Independent per-context exponents leave no
     * algebraic relation to decide at all.
     *
     * 48 bytes of SHA-256 output are reduced mod r, so the bias is < 2^-128.
     */
    static deriveNymKey(masterSecret: bigint, context: string): bigint;
    /**
     * Pseudonym for a context: Nym_ctx = deriveNymKey(ms, ctx) · H2C("BBS_PSEUDONYM_"+ctx).
     * Deterministic in (ms, context) — that is what makes it a pseudonym — but unlinkable
     * across contexts. Pass context = '' for the holder's base pseudonym.
     */
    static derivePseudonym(masterSecret: bigint, context: string): G1PointType;
}
export type { G1PointType as G1Point };
/**
 * Hash Functions for Fiat-Shamir Transform
 */
export declare class HashOperations {
    /**
     * Compute challenge for zero-knowledge proofs using Fiat-Shamir
     */
    static computeChallenge(commitment: Uint8Array, T: Uint8Array, context: Uint8Array, nonce: Uint8Array): bigint;
    /**
     * Hash data to create context string
     */
    static createContext(did: string, schemaId: string, nonce: Uint8Array): Uint8Array;
    /**
     * Encode attribute to field element
     */
    static encodeAttribute(value: string | number | boolean): bigint;
}
/**
 * Utility functions
 */
export declare class CryptoUtils {
    /**
     * Generate cryptographically secure random bytes
     */
    static randomBytes(length: number): Uint8Array;
    /**
     * Convert hex string to Uint8Array
     */
    static hexToBytes(hex: string): Uint8Array;
    /**
     * Convert Uint8Array to hex string
     */
    static bytesToHex(bytes: Uint8Array): string;
    /**
     * Constant-time comparison
     */
    static constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean;
}
