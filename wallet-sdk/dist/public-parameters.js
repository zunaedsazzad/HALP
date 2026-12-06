"use strict";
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
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.PublicParametersManager = exports.TrustedSetup = void 0;
const fs = __importStar(require("fs"));
const path = __importStar(require("path"));
/**
 * Trusted Setup for Baby JubJub Parameters
 *
 * Unlike BLS12-381 Pedersen commitments which required deriving many generators,
 * Baby JubJub Pedersen only needs two fixed points:
 * - G: the standard base point (publicly known, from circomlib)
 * - H: derived via hash-to-curve (verifiably random, no trapdoor)
 */
class TrustedSetup {
    /**
     * Generate Baby JubJub public parameters
     */
    static generateParameters() {
        console.log('\n========== GENERATING BABY JUBJUB PUBLIC PARAMETERS ==========');
        console.log('Curve: Baby JubJub (embedded in BN254)');
        // G = BASE8 from circomlib (standard Baby JubJub generator)
        const G = {
            x: BigInt('5299619240641551281634865583518297030282874472190772894086521144482721001553').toString(16).padStart(64, '0'),
            y: BigInt('16950150798460657717958625567821834550301663161624707787222815936182638968203').toString(16).padStart(64, '0')
        };
        // H = independently derived generator (must match circuit and babyjub-commitment.ts)
        const H = {
            x: BigInt('17777552123799933955779906779655732241715742912184938656739573121738514868268').toString(16).padStart(64, '0'),
            y: BigInt('2626589144620713026669568689430873010625803728049924121243784502389097019475').toString(16).padStart(64, '0')
        };
        console.log(`  ✓ Generator G (BASE8): (${G.x.substring(0, 16)}..., ${G.y.substring(0, 16)}...)`);
        console.log(`  ✓ Generator H (hash-to-curve): (${H.x.substring(0, 16)}..., ${H.y.substring(0, 16)}...)`);
        const params = {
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
    static saveParameters(params, filePath) {
        const dirPath = path.dirname(filePath);
        if (!fs.existsSync(dirPath)) {
            fs.mkdirSync(dirPath, { recursive: true });
        }
        fs.writeFileSync(filePath, JSON.stringify(params, null, 2));
        console.log(`Parameters saved to ${filePath}`);
    }
}
exports.TrustedSetup = TrustedSetup;
/**
 * Public Parameters Manager
 * Loads and provides access to Baby JubJub generators
 */
class PublicParametersManager {
    /**
     * Load parameters from file
     */
    static loadParameters(filePath) {
        if (this.loaded && this.params) {
            return this.params;
        }
        const defaultPaths = [
            filePath,
            './public-parameters.json',
            path.join(__dirname, '..', 'public-parameters.json'),
            path.join(__dirname, '..', '..', 'public-parameters.json'),
            path.join(process.cwd(), 'public-parameters.json')
        ].filter(Boolean);
        for (const p of defaultPaths) {
            try {
                if (fs.existsSync(p)) {
                    const data = fs.readFileSync(p, 'utf-8');
                    this.params = JSON.parse(data);
                    this.loaded = true;
                    console.log(`[PublicParametersManager] Loaded Baby JubJub parameters from ${p}`);
                    return this.params;
                }
            }
            catch (e) {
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
    static getGeneratorG() {
        this.ensureLoaded();
        return {
            x: BigInt('0x' + this.params.generatorG.x),
            y: BigInt('0x' + this.params.generatorG.y)
        };
    }
    /**
     * Get generator H point coordinates as BigInt
     */
    static getGeneratorH() {
        this.ensureLoaded();
        return {
            x: BigInt('0x' + this.params.generatorH.x),
            y: BigInt('0x' + this.params.generatorH.y)
        };
    }
    /**
     * Get the full parameters object
     */
    static getParameters() {
        this.ensureLoaded();
        return this.params;
    }
    /**
     * Check if parameters are loaded
     */
    static isLoaded() {
        return this.loaded;
    }
    static ensureLoaded() {
        if (!this.loaded || !this.params) {
            this.loadParameters();
        }
    }
}
exports.PublicParametersManager = PublicParametersManager;
PublicParametersManager.params = null;
PublicParametersManager.loaded = false;
exports.default = PublicParametersManager;
