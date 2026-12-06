"use strict";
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
var __exportStar = (this && this.__exportStar) || function(m, exports) {
    for (var p in m) if (p !== "default" && !Object.prototype.hasOwnProperty.call(exports, p)) __createBinding(exports, m, p);
};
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
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.AuthOrchestrator = exports.BlindIssuance = exports.CrossGroupBits = exports.CrossGroup = exports.BabyJub = exports.BbsNoble = exports.HybridProofGeneratorClass = exports.HybridProofGenerator = exports.AuthProofGeneratorClass = exports.AuthProofGenerator = exports.NullifierManager = exports.PoseidonHash = exports.BabyJubCommitmentClass = exports.BabyJubCommitment = exports.PublicParametersManager = exports.TrustedSetup = exports.CommitmentProtocol = exports.MasterSecretManager = exports.EnhancedCredentialManager = exports.ProofGenerator = exports.CredentialManager = void 0;
var credential_manager_1 = require("./credential-manager");
Object.defineProperty(exports, "CredentialManager", { enumerable: true, get: function () { return __importDefault(credential_manager_1).default; } });
var proof_generator_1 = require("./proof-generator");
Object.defineProperty(exports, "ProofGenerator", { enumerable: true, get: function () { return __importDefault(proof_generator_1).default; } });
__exportStar(require("./pseudonym-deriver"), exports);
var credential_manager_enhanced_1 = require("./credential-manager-enhanced");
Object.defineProperty(exports, "EnhancedCredentialManager", { enumerable: true, get: function () { return __importDefault(credential_manager_enhanced_1).default; } });
var master_secret_manager_1 = require("./master-secret-manager");
Object.defineProperty(exports, "MasterSecretManager", { enumerable: true, get: function () { return __importDefault(master_secret_manager_1).default; } });
var commitment_protocol_1 = require("./commitment-protocol");
Object.defineProperty(exports, "CommitmentProtocol", { enumerable: true, get: function () { return __importDefault(commitment_protocol_1).default; } });
var public_parameters_1 = require("./public-parameters");
Object.defineProperty(exports, "TrustedSetup", { enumerable: true, get: function () { return public_parameters_1.TrustedSetup; } });
Object.defineProperty(exports, "PublicParametersManager", { enumerable: true, get: function () { return __importDefault(public_parameters_1).default; } });
__exportStar(require("./crypto-utils"), exports);
// Baby JubJub Commitment (unified commitment scheme)
var babyjub_commitment_1 = require("./babyjub-commitment");
Object.defineProperty(exports, "BabyJubCommitment", { enumerable: true, get: function () { return __importDefault(babyjub_commitment_1).default; } });
Object.defineProperty(exports, "BabyJubCommitmentClass", { enumerable: true, get: function () { return babyjub_commitment_1.BabyJubCommitment; } });
// Authentication Protocol Exports
var poseidon_hash_1 = require("./poseidon-hash");
Object.defineProperty(exports, "PoseidonHash", { enumerable: true, get: function () { return __importDefault(poseidon_hash_1).default; } });
var nullifier_manager_1 = require("./nullifier-manager");
Object.defineProperty(exports, "NullifierManager", { enumerable: true, get: function () { return __importDefault(nullifier_manager_1).default; } });
var auth_proof_generator_1 = require("./auth-proof-generator");
Object.defineProperty(exports, "AuthProofGenerator", { enumerable: true, get: function () { return __importDefault(auth_proof_generator_1).default; } });
Object.defineProperty(exports, "AuthProofGeneratorClass", { enumerable: true, get: function () { return auth_proof_generator_1.AuthProofGenerator; } });
__exportStar(require("./auth-types"), exports);
__exportStar(require("./bbs-proof-utils"), exports);
// Hybrid Proof Generation (SNARK + BBS+)
var hybrid_proof_generator_1 = require("./hybrid-proof-generator");
Object.defineProperty(exports, "HybridProofGenerator", { enumerable: true, get: function () { return __importDefault(hybrid_proof_generator_1).default; } });
Object.defineProperty(exports, "HybridProofGeneratorClass", { enumerable: true, get: function () { return hybrid_proof_generator_1.HybridProofGenerator; } });
// ── Option 1: hidden-ms cross-group binding (Stages 1–3) ──────────────────────
// Namespaced to avoid name collisions with the legacy exports above.
exports.BbsNoble = __importStar(require("./bbs-noble")); // hand-rolled BBS+ (blind issuance + transcript PoK)
exports.BabyJub = __importStar(require("./babyjub-noble")); // Baby JubJub over @noble/curves
exports.CrossGroup = __importStar(require("./crossgroup-bounded")); // Leg C: bounded-response cross-group equality
exports.CrossGroupBits = __importStar(require("./crossgroup-eq-bits")); // Leg C baseline: bit decomposition (slow; evaluation only)
exports.BlindIssuance = __importStar(require("./blind-issuance")); // blind BBS+ issuance (wallet ↔ issuer)
exports.AuthOrchestrator = __importStar(require("./auth-orchestrator")); // Legs A+C under one Fiat–Shamir challenge
