"use strict";
/**
 * Pedersen Commitment Protocol (Baby JubJub)
 *
 * Implements Pedersen commitments and Schnorr zero-knowledge proofs
 * on the Baby JubJub curve for privacy-preserving credential issuance.
 *
 * The commitment C = ms·G + r·H is:
 * - Created by the holder during issuance
 * - Proven via Schnorr sigma protocol (lightweight, no SNARK)
 * - Verified by the issuer before signing the credential
 * - Embedded in the BBS+ credential as message[0]
 * - Later verified inside the Groth16 SNARK at authentication time
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.CommitmentProtocol = void 0;
const babyjub_commitment_1 = require("./babyjub-commitment");
const sha2_js_1 = require("@noble/hashes/sha2.js");
const crypto_1 = require("crypto");
/**
 * Pedersen Commitment Protocol Implementation (Baby JubJub)
 */
class CommitmentProtocol {
    constructor() {
        this.initialized = false;
    }
    /**
     * Ensure Baby JubJub is initialized
     */
    async ensureInit() {
        if (!this.initialized) {
            await babyjub_commitment_1.BabyJubCommitment.init();
            this.initialized = true;
        }
    }
    /**
     * Create Baby JubJub Pedersen commitment: C = ms·G + r·H
     *
     * @param masterSecret - Holder's master secret
     * @param blindingFactor - Optional blinding factor (generated if not provided)
     * @returns Commitment data with point coordinates and blinding factor
     */
    async createCommitment(masterSecret, blindingFactor) {
        await this.ensureInit();
        console.log('\n[Creating Baby JubJub Pedersen Commitment]');
        console.log('  Curve: Baby JubJub (embedded in BN254)');
        console.log('  Formula: C = ms·G + r·H');
        const { Cx, Cy, blindingFactor: r } = babyjub_commitment_1.BabyJubCommitment.createCommitment(masterSecret, blindingFactor);
        const commitmentHex = babyjub_commitment_1.BabyJubCommitment.commitmentToHex(Cx, Cy);
        console.log(`  ✓ Commitment created: ${commitmentHex.substring(0, 24)}...`);
        return { Cx, Cy, commitmentHex, blindingFactor: r };
    }
    /**
     * Generate Schnorr zero-knowledge proof of commitment opening.
     * Proves knowledge of (ms, r) such that C = ms·G + r·H.
     * Uses Schnorr sigma protocol with Fiat-Shamir transform.
     */
    async generateProof(masterSecret, blindingFactor, Cx, Cy, context) {
        await this.ensureInit();
        console.log('\n[Generating Baby JubJub Schnorr Proof]');
        console.log('  Proving knowledge of (ms, r) such that C = ms·G + r·H');
        const proof = babyjub_commitment_1.BabyJubCommitment.generateSchnorrProof(masterSecret, blindingFactor, Cx, Cy, context);
        console.log('  ✓ Schnorr proof generated');
        return {
            Cx: proof.Cx,
            Cy: proof.Cy,
            Tx: proof.Tx,
            Ty: proof.Ty,
            challenge: proof.challenge,
            s_ms: proof.s_ms,
            s_r: proof.s_r,
            nonce: proof.nonce
        };
    }
    /**
     * Verify Schnorr zero-knowledge proof.
     * Verifies that prover knows (ms, r) opening of commitment.
     */
    async verifyProof(proof, context) {
        await this.ensureInit();
        console.log('\n[Verifying Baby JubJub Schnorr Proof]');
        const schnorrProof = {
            Cx: proof.Cx,
            Cy: proof.Cy,
            Tx: proof.Tx,
            Ty: proof.Ty,
            challenge: proof.challenge,
            s_ms: proof.s_ms,
            s_r: proof.s_r,
            nonce: proof.nonce
        };
        const isValid = babyjub_commitment_1.BabyJubCommitment.verifySchnorrProof(schnorrProof, context);
        if (isValid) {
            console.log('  ✓ Proof is VALID — holder knows the commitment opening');
        }
        else {
            console.log('  ✗ Proof is INVALID');
        }
        return isValid;
    }
    /**
     * Create complete commitment request for credential issuance
     */
    async createCommitmentRequest(holderDid, pseudonym, masterSecret, allAttributes, revealedAttributeKeys, credentialSchema) {
        await this.ensureInit();
        console.log('\n========== CREATING COMMITMENT REQUEST ==========');
        console.log(`Holder DID: ${holderDid}`);
        console.log(`Credential Schema: ${credentialSchema}`);
        // Create Baby JubJub Pedersen commitment
        const commitmentData = await this.createCommitment(masterSecret);
        // Generate context
        const nonce = (0, crypto_1.randomBytes)(32);
        const contextData = Buffer.concat([
            Buffer.from(holderDid, 'utf-8'),
            Buffer.from(credentialSchema, 'utf-8'),
            nonce
        ]);
        const context = (0, sha2_js_1.sha256)(contextData);
        // Generate Schnorr proof
        const proof = await this.generateProof(masterSecret, commitmentData.blindingFactor, commitmentData.Cx, commitmentData.Cy, context);
        // Extract revealed attributes
        const revealedAttributes = {};
        for (const key of revealedAttributeKeys) {
            if (key in allAttributes) {
                revealedAttributes[key] = allAttributes[key];
            }
        }
        const request = {
            holderDid,
            pseudonym,
            commitment: commitmentData.commitmentHex,
            proof,
            revealedAttributes,
            credentialSchema,
            timestamp: Date.now(),
            nonce
        };
        console.log('✅ Commitment request created (Baby JubJub Pedersen)');
        console.log('========== REQUEST CREATION COMPLETE ==========\n');
        return {
            request,
            blindingFactor: commitmentData.blindingFactor
        };
    }
}
exports.CommitmentProtocol = CommitmentProtocol;
exports.default = CommitmentProtocol;
