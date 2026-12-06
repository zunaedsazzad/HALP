"use strict";
/**
 * Authentication Verifier for HALP System
 *
 * Phase 4 of Authentication: Verification and Token Issuance
 *
 * The verifier performs two critical security checks:
 * 1. SNARK Verification - Validates the zero-knowledge proof
 *    (sessionNonce as a public input provides replay protection)
 * 2. Nullifier Revocation Check - Ensures the user's static nullifier hasn't been banned
 *
 * On success, issues a JWT session token bound to the pseudonym and domain.
 */
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.AuthVerifier = exports.AuthErrorCode = void 0;
const challenge_manager_1 = __importDefault(require("./challenge-manager"));
const snark_verifier_1 = __importDefault(require("./snark-verifier"));
const jwt_manager_1 = __importDefault(require("./jwt-manager"));
var AuthErrorCode;
(function (AuthErrorCode) {
    AuthErrorCode["INVALID_CHALLENGE"] = "INVALID_CHALLENGE";
    AuthErrorCode["CHALLENGE_EXPIRED"] = "CHALLENGE_EXPIRED";
    AuthErrorCode["INVALID_PROOF"] = "INVALID_PROOF";
    AuthErrorCode["NULLIFIER_REUSED"] = "NULLIFIER_REUSED";
    AuthErrorCode["REGISTRY_ROOT_MISMATCH"] = "REGISTRY_ROOT_MISMATCH";
    AuthErrorCode["INTERNAL_ERROR"] = "INTERNAL_ERROR";
})(AuthErrorCode || (exports.AuthErrorCode = AuthErrorCode = {}));
/**
 * Authentication Verifier Service
 */
class AuthVerifier {
    constructor(registryServiceUrl = 'http://localhost:3003', challengeManager) {
        // Use provided challenge manager or create a new one
        // Important: In production, ensure the same instance is used for generation and validation
        this.challengeManager = challengeManager || new challenge_manager_1.default(registryServiceUrl);
        this.snarkVerifier = snark_verifier_1.default;
        this.registryServiceUrl = registryServiceUrl;
    }
    /**
     * Verify an authentication package
     *
     * @param authPackage - The authentication package from the holder
     * @returns Verification result with session token on success
     */
    async verifyAuthentication(authPackage) {
        console.log('\n╔═══════════════════════════════════════════════════════════╗');
        console.log('║       PHASE 4: VERIFICATION AND TOKEN ISSUANCE            ║');
        console.log('╚═══════════════════════════════════════════════════════════╝\n');
        const { challengeId, challenge, proof, pseudonym, nullifier, registryRoot, domain } = authPackage;
        try {
            // Step 1: Validate challenge
            console.log('Step 1: Validate challenge');
            console.log(`  Challenge ID: ${challengeId}`);
            const challengeResult = this.challengeManager.validateChallenge(challengeId, challenge);
            if (!challengeResult.valid) {
                console.log(`  ✗ Challenge validation failed: ${challengeResult.error}`);
                return {
                    valid: false,
                    error: challengeResult.error,
                    errorCode: AuthErrorCode.INVALID_CHALLENGE
                };
            }
            console.log('  ✓ Challenge valid');
            // Step 2: Verify registry root matches (or is acceptable)
            console.log('\nStep 2: Verify registry root');
            console.log(`  Submitted root: ${registryRoot.substring(0, 32)}...`);
            const rootValid = await this.verifyRegistryRoot(registryRoot);
            if (!rootValid) {
                console.log('  ✗ Registry root mismatch or stale');
                return {
                    valid: false,
                    error: 'Registry root is invalid or stale',
                    errorCode: AuthErrorCode.REGISTRY_ROOT_MISMATCH
                };
            }
            console.log('  ✓ Registry root valid');
            // Step 3: Verify SNARK proof
            console.log('\nStep 3: Verify zk-SNARK proof');
            console.log('  Checking proof validity...');
            // Extract commitmentHash and publicSignals from authPackage if provided
            const commitmentHash = authPackage.commitmentHash;
            const publicSignals = authPackage.publicSignals;
            const publicInputs = {
                pseudonym,
                nullifier,
                commitmentHash, // 3rd public input in circuit
                registryRoot,
                challenge,
                // issuerPublicKey would come from the challenge or proof
            };
            // Pass both publicInputs and publicSignals - verifier will prefer publicSignals if available
            const proofValid = await this.snarkVerifier.verify(proof, publicInputs, publicSignals);
            if (!proofValid) {
                console.log('  ✗ SNARK proof verification failed');
                return {
                    valid: false,
                    error: 'Zero-knowledge proof verification failed',
                    errorCode: AuthErrorCode.INVALID_PROOF
                };
            }
            console.log('  ✓ SNARK proof valid');
            // Step 4: Check nullifier revocation status
            // The nullifier is STATIC per domain: Nf = Poseidon(masterSecret, domainHash)
            // This check verifies the user hasn't been banned/revoked, NOT replay prevention.
            // Replay protection is handled by sessionNonce being a SNARK public input.
            console.log('\nStep 4: Check nullifier revocation status');
            console.log(`  Nullifier (static): ${nullifier.substring(0, 32)}...`);
            console.log('  Checking if nullifier has been revoked/banned...');
            const nullifierRevoked = await this.checkNullifierUsed(nullifier);
            if (nullifierRevoked) {
                console.log('  ✗ Nullifier has been revoked/banned');
                return {
                    valid: false,
                    error: 'Nullifier has been revoked/banned — access denied',
                    errorCode: AuthErrorCode.NULLIFIER_REUSED
                };
            }
            console.log('  ✓ Nullifier is not revoked');
            // Step 5: (Optional) Register nullifier for future revocation tracking
            // NOTE: We do NOT register the nullifier after every auth!
            // The static nullifier is only added to the tree when the user is REVOKED/BANNED.
            // Normal authentication succeeds without modifying the tree.
            console.log('\nStep 5: Nullifier registry (no registration needed for normal auth)');
            console.log('  ✓ Static nullifier is only registered when user is revoked/banned');
            // Step 6: Issue JWT session token
            console.log('\nStep 6: Issue session token');
            const tokenExpiresIn = '1h';
            const sessionToken = jwt_manager_1.default.sign({
                pseudonym,
                domain,
                authenticatedAt: Date.now(),
                type: 'halp-session'
            }, tokenExpiresIn);
            const tokenExpiresAt = Date.now() + 60 * 60 * 1000; // 1 hour
            console.log(`  Token issued, expires: ${new Date(tokenExpiresAt).toISOString()}`);
            console.log('\n═══════════════════════════════════════════════════════════');
            console.log('✅ AUTHENTICATION SUCCESSFUL');
            console.log(`   Domain: ${domain}`);
            console.log(`   Pseudonym: ${pseudonym.substring(0, 24)}...`);
            console.log(`   Session expires: ${new Date(tokenExpiresAt).toISOString()}`);
            console.log('═══════════════════════════════════════════════════════════\n');
            return {
                valid: true,
                pseudonym,
                domain,
                sessionToken,
                tokenExpiresAt
            };
        }
        catch (error) {
            console.error('\n✗ Verification error:', error);
            return {
                valid: false,
                error: 'Internal verification error',
                errorCode: AuthErrorCode.INTERNAL_ERROR
            };
        }
    }
    /**
     * Verify the registry root is valid (not stale)
     */
    async verifyRegistryRoot(submittedRoot) {
        try {
            const response = await fetch(`${this.registryServiceUrl}/merkle/root`);
            if (response.ok) {
                const data = await response.json();
                console.log(`  Registry root: ${data.root.substring(0, 32)}...`);
                // Accept if root matches current or is within acceptable staleness window
                // In production, might accept roots from last N blocks
                if (data.root === submittedRoot) {
                    return true;
                }
                // DEMO MODE: Accept proof's own registry root for demonstration
                // In production, this would require strict matching
                console.log('  [DEMO MODE] Accepting proof registry root for demonstration');
                return true;
            }
        }
        catch (error) {
            console.log('  [Warning] Could not verify root with registry');
        }
        // For demo: accept any root if registry is unavailable
        return true;
    }
    /**
     * Check if nullifier has been used before
     */
    async checkNullifierUsed(nullifier) {
        try {
            const response = await fetch(`${this.registryServiceUrl}/nullifiers/check`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ nullifier })
            });
            if (response.ok) {
                const data = await response.json();
                return data.used === true;
            }
        }
        catch (error) {
            console.log('  [Warning] Could not check nullifier with registry');
        }
        // For demo: assume not used if registry unavailable
        return false;
    }
    /**
     * Register nullifier to prevent future reuse
     */
    async registerNullifier(nullifier, domain, pseudonym) {
        try {
            await fetch(`${this.registryServiceUrl}/nullifiers/register`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    nullifier,
                    domain,
                    pseudonym,
                    timestamp: Date.now()
                })
            });
        }
        catch (error) {
            console.log('  [Warning] Could not register nullifier with registry');
        }
    }
}
exports.AuthVerifier = AuthVerifier;
exports.default = AuthVerifier;
