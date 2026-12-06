/**
 * Poseidon Hash Implementation for HALP Authentication
 *
 * Uses circomlibjs to ensure exact compatibility with circomlib circuits.
 * This is critical for ZK-SNARK proof generation.
 */
/**
 * Poseidon Hash Functions
 * Uses circomlibjs for exact circuit compatibility
 */
export declare class PoseidonHash {
    private static poseidon;
    private static initialized;
    private static initPromise;
    /**
     * Ensure Poseidon is initialized (call this before using hash functions)
     */
    static init(): Promise<void>;
    /**
     * Get or initialize Poseidon
     */
    private static getPoseidon;
    /**
     * Hash two field elements (synchronous - requires prior init)
     * H(a, b) - most common usage
     */
    static hash2(a: bigint, b: bigint): bigint;
    /**
     * Derive the static per-domain nullifier: Nf = Poseidon(ms, domainHash) mod 2^252.
     *
     * MUST be the single source of truth for nullifier derivation — halp-auth.circom
     * constrains the public `nullifier` signal to the low 252 bits of the Poseidon output
     * (see the Num2Bits_strict mask there), because the indexed-tree ordering uses
     * circomlib's LessThan(252), which is unsound for wider inputs. A caller that uses a
     * raw hash2() here will produce a witness the circuit rejects.
     */
    static deriveNullifier(masterSecret: bigint, domainHash: bigint): bigint;
    /**
     * Hash three field elements (synchronous - requires prior init)
     * H(a, b, c)
     */
    static hash3(a: bigint, b: bigint, c: bigint): bigint;
    /**
     * Async version of hash2 (auto-initializes)
     */
    static hash2Async(a: bigint, b: bigint): Promise<bigint>;
    /**
     * Async version of hash3 (auto-initializes)
     */
    static hash3Async(a: bigint, b: bigint, c: bigint): Promise<bigint>;
    /**
     * Hash variable number of field elements
     */
    static hashMany(inputs: bigint[]): bigint;
    /**
     * Async version of hashMany (auto-initializes)
     */
    static hashManyAsync(inputs: bigint[]): Promise<bigint>;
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
    static hashBytes(data: Uint8Array): bigint;
    /**
     * Hash a string to a field element
     */
    static hashString(str: string): bigint;
    /**
     * Async version of hashString
     */
    static hashStringAsync(str: string): Promise<bigint>;
    /**
     * Convert field element to hex string
     */
    static toHex(value: bigint): string;
    /**
     * Convert hex string to field element
     */
    static fromHex(hex: string): bigint;
}
export default PoseidonHash;
