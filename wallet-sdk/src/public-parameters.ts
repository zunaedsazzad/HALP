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

import * as fs from 'fs';
import * as path from 'path';

export interface BabyJubGenerator {
  x: string;  // hex-encoded x-coordinate
  y: string;  // hex-encoded y-coordinate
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
export class TrustedSetup {
  /**
   * Generate Baby JubJub public parameters
   */
  static generateParameters(): PublicParameters {
    console.log('\n========== GENERATING BABY JUBJUB PUBLIC PARAMETERS ==========');
    console.log('Curve: Baby JubJub (embedded in BN254)');

    // G = BASE8 from circomlib (standard Baby JubJub generator)
    const G: BabyJubGenerator = {
      x: BigInt('5299619240641551281634865583518297030282874472190772894086521144482721001553').toString(16).padStart(64, '0'),
      y: BigInt('16950150798460657717958625567821834550301663161624707787222815936182638968203').toString(16).padStart(64, '0')
    };

    // H = independently derived generator (must match circuit and babyjub-commitment.ts)
    const H: BabyJubGenerator = {
      x: BigInt('17777552123799933955779906779655732241715742912184938656739573121738514868268').toString(16).padStart(64, '0'),
      y: BigInt('2626589144620713026669568689430873010625803728049924121243784502389097019475').toString(16).padStart(64, '0')
    };

    console.log(`  ✓ Generator G (BASE8): (${G.x.substring(0, 16)}..., ${G.y.substring(0, 16)}...)`);
    console.log(`  ✓ Generator H (hash-to-curve): (${H.x.substring(0, 16)}..., ${H.y.substring(0, 16)}...)`);

    const params: PublicParameters = {
      generatorG: G,
      generatorH: H,
      curve: 'babyjubjub',
      version: '2.0.0-babyjub',
      generatedAt: new Date().toISOString()
    };

    console.log('========== PARAMETER GENERATION COMPLETE ==========\n');

    return params;
  }

  /**
   * Save parameters to file
   */
  static saveParameters(params: PublicParameters, filePath: string): void {
    const dirPath = path.dirname(filePath);
    if (!fs.existsSync(dirPath)) {
      fs.mkdirSync(dirPath, { recursive: true });
    }
    fs.writeFileSync(filePath, JSON.stringify(params, null, 2));
    console.log(`Parameters saved to ${filePath}`);
  }
}

/**
 * Public Parameters Manager
 * Loads and provides access to Baby JubJub generators
 */
export class PublicParametersManager {
  private static params: PublicParameters | null = null;
  private static loaded = false;

  /**
   * Load parameters from file
   */
  static loadParameters(filePath?: string): PublicParameters {
    if (this.loaded && this.params) {
      return this.params;
    }

    const defaultPaths = [
      filePath,
      './public-parameters.json',
      path.join(__dirname, '..', 'public-parameters.json'),
      path.join(__dirname, '..', '..', 'public-parameters.json'),
      path.join(process.cwd(), 'public-parameters.json')
    ].filter(Boolean) as string[];

    for (const p of defaultPaths) {
      try {
        if (fs.existsSync(p)) {
          const data = fs.readFileSync(p, 'utf-8');
          this.params = JSON.parse(data);
          this.loaded = true;
          console.log(`[PublicParametersManager] Loaded Baby JubJub parameters from ${p}`);
          return this.params!;
        }
      } catch (e) {
        // Try next path
      }
    }

    // If no file found, generate default parameters
    console.log('[PublicParametersManager] No parameter file found, generating defaults...');
    this.params = TrustedSetup.generateParameters();
    this.loaded = true;
    return this.params;
  }

  /**
   * Get generator G point coordinates as BigInt
   */
  static getGeneratorG(): { x: bigint; y: bigint } {
    this.ensureLoaded();
    return {
      x: BigInt('0x' + this.params!.generatorG.x),
      y: BigInt('0x' + this.params!.generatorG.y)
    };
  }

  /**
   * Get generator H point coordinates as BigInt
   */
  static getGeneratorH(): { x: bigint; y: bigint } {
    this.ensureLoaded();
    return {
      x: BigInt('0x' + this.params!.generatorH.x),
      y: BigInt('0x' + this.params!.generatorH.y)
    };
  }

  /**
   * Get the full parameters object
   */
  static getParameters(): PublicParameters {
    this.ensureLoaded();
    return this.params!;
  }

  /**
   * Check if parameters are loaded
   */
  static isLoaded(): boolean {
    return this.loaded;
  }

  private static ensureLoaded(): void {
    if (!this.loaded || !this.params) {
      this.loadParameters();
    }
  }
}

export default PublicParametersManager;
