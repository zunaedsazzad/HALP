"use strict";
/**
 * Revocation Manager
 *
 * Orchestrates the ban lifecycle by translating application-layer identities
 * (pseudonyms) into cryptographic revocations (nullifiers in the IMT).
 */
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const session_tracker_1 = __importDefault(require("./session-tracker"));
const intrusion_detection_1 = __importDefault(require("./intrusion-detection"));
const crypto_1 = require("crypto");
class RevocationManager {
    constructor(registryServiceUrl = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003') {
        // In-memory audit log for demonstration. Production should use DB.
        this.auditLog = new Map();
        this.registryServiceUrl = registryServiceUrl;
        // Wire up IDS automated bans
        intrusion_detection_1.default.on('ban-triggered', async (event) => {
            console.log(`[RevocationManager] Received auto-ban request for pseudonym: ${event.pseudonym}`);
            await this.revokeByPseudonym(event.pseudonym, event.reason, event.details, 'ids-automated');
        });
    }
    /**
     * Revoke access for a specific nullifier by adding it to the Indexed Merkle Tree
     */
    async revoke(nullifier, pseudonym, domain, reason, details, revokedBy) {
        console.log(`\n[RevocationManager] Executing Revocation for Nullifier: ${nullifier.substring(0, 24)}...`);
        console.log(`  Reason: ${reason} | Details: ${details}`);
        let registryTxSuccess = false;
        try {
            // Execute State Transition: Inform Registry Service to append Nf
            const response = await fetch(`${this.registryServiceUrl}/nullifiers/register`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    nullifier,
                    domain,
                    pseudonym: pseudonym || 'unknown',
                    timestamp: Date.now()
                })
            });
            if (response.ok) {
                registryTxSuccess = true;
                console.log(`  ✓ Nullifier successfully appended to Indexed Merkle Tree.`);
            }
            else {
                const errorData = await response.json();
                // If it's 409 Conflict, it means the nullifier is already in the tree. We consider that a success for our purposes.
                if (response.status === 409) {
                    registryTxSuccess = true;
                    console.log(`  ✓ Nullifier was already present in Indexed Merkle Tree.`);
                }
                else {
                    console.error(`  ✗ Registry service returned error:`, errorData);
                }
            }
        }
        catch (error) {
            console.error(`  ✗ Could not communicate with registry service:`, error);
        }
        const record = {
            id: (0, crypto_1.randomUUID)(),
            nullifier,
            pseudonym,
            domain,
            reason,
            details,
            revokedAt: Date.now(),
            revokedBy,
            registryTxSuccess
        };
        this.auditLog.set(record.id, record);
        return record;
    }
    /**
     * Look up a nullifier via session tracker and revoke it.
     */
    async revokeByPseudonym(pseudonym, reason, details, revokedBy) {
        console.log(`\n[RevocationManager] Attempting to revoke pseudonym: ${pseudonym.substring(0, 24)}...`);
        const session = session_tracker_1.default.getSessionByPseudonym(pseudonym);
        if (!session) {
            console.log(`  ✗ Failed to find active nullifier mapping for pseudonym. Cannot execute cryptographic ban.`);
            return null;
        }
        return await this.revoke(session.nullifier, session.pseudonym, session.domain, reason, details, revokedBy);
    }
    getRevocationHistory() {
        return Array.from(this.auditLog.values()).sort((a, b) => b.revokedAt - a.revokedAt);
    }
    getRevocationById(id) {
        return this.auditLog.get(id) || null;
    }
}
// Single instance
exports.default = new RevocationManager();
