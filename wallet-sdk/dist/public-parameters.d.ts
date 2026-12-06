/**
 * Public Parameters Manager (Baby JubJub)
 *
 * Manages generator points for the Baby JubJub Pedersen commitment scheme.
 *
 * The generators are:
 * - G_jub: Standard Baby JubJub base point (BASE8 from circomlib)
 * - H_jub: Independent "nothing up my sleeve" generator for blinding
 *
 * These generators must match the constants in:
 * - circuits/halp-auth.circom (BASE_G, BASE_H)
 * - wallet-sdk/src/babyjub-commitment.ts (G, H)
 */
export interface BabyJubGenerator {
    x: string;
    y: string;
}
export interface PublicParameters {
    /** Baby JubJub base point G (for master secret) */
    generatorG: BabyJubGenerator;
    /** Baby JubJub blinding generator H (for blinding factor) */
    generatorH: BabyJubGenerator;
    /** Curve name */
    curve: string;
    /** Version identifier */
    version: string;
    /** Timestamp of parameter generation */
    generatedAt: string;
}
/**
 * Trusted Setup for Baby JubJub Parameters
 *
 * Unlike BLS12-381 Pedersen commitments which required deriving many generators,
 * Baby JubJub Pedersen only needs two fixed points:
 * - G: the standard base point (publicly known, from circomlib)
 * - H: derived via hash-to-curve (verifiably random, no trapdoor)
 */
export declare class TrustedSetup {
    /**
     * Generate Baby JubJub public parameters
     */
    static generateParameters(): PublicParameters;
    /**
     * Save parameters to file
     */
    static saveParameters(params: PublicParameters, filePath: string): void;
}
/**
 * Public Parameters Manager
 * Loads and provides access to Baby JubJub generators
 */
export declare class PublicParametersManager {
    private static params;
    private static loaded;
    /**
     * Load parameters from file
     */
    static loadParameters(filePath?: string): PublicParameters;
    /**
     * Get generator G point coordinates as BigInt
     */
    static getGeneratorG(): {
        x: bigint;
        y: bigint;
    };
    /**
     * Get generator H point coordinates as BigInt
     */
    static getGeneratorH(): {
        x: bigint;
        y: bigint;
    };
    /**
     * Get the full parameters object
     */
    static getParameters(): PublicParameters;
    /**
     * Check if parameters are loaded
     */
    static isLoaded(): boolean;
    private static ensureLoaded;
}
export default PublicParametersManager;
