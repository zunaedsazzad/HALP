"use strict";
/**
 * Session Tracker
 *
 * Maintains the mapping between a Pseudonym (P) and a Nullifier (Nf).
 * This mapping is critical for the revocation system, as the IDS only sees
 * pseudonyms, but the registry requires a nullifier to execute a ban.
 *
 * Note: In a production environment, this should be backed by Redis or a DB
 * with an appropriate TTL for active sessions.
 */
Object.defineProperty(exports, "__esModule", { value: true });
class SessionTracker {
    constructor() {
        // Map of pseudonym -> SessionRecord
        this.sessions = new Map();
        // Default TTL: 24 hours
        this.TTL_MS = 24 * 60 * 60 * 1000;
        // Run cleanup every hour
        this.cleanupInterval = setInterval(() => this.cleanup(), 60 * 60 * 1000);
    }
    /**
     * Record a successful authentication session
     */
    recordSession(pseudonym, nullifier, domain) {
        this.sessions.set(pseudonym, {
            pseudonym,
            nullifier,
            domain,
            lastActiveAt: Date.now()
        });
    }
    /**
     * Look up a nullifier by its associated pseudonym
     */
    getNullifierByPseudonym(pseudonym) {
        const record = this.sessions.get(pseudonym);
        return record ? record.nullifier : null;
    }
    /**
     * Get full session record by pseudonym
     */
    getSessionByPseudonym(pseudonym) {
        return this.sessions.get(pseudonym) || null;
    }
    /**
     * Update the last active timestamp for a pseudonym
     */
    updateActivity(pseudonym) {
        const record = this.sessions.get(pseudonym);
        if (record) {
            record.lastActiveAt = Date.now();
        }
    }
    /**
     * Get all active sessions (for admin purposes)
     */
    getAllSessions() {
        this.cleanup(); // Clean before returning
        return Array.from(this.sessions.values());
    }
    /**
     * Remove expired sessions
     */
    cleanup() {
        const now = Date.now();
        for (const [pseudonym, record] of this.sessions.entries()) {
            if (now - record.lastActiveAt > this.TTL_MS) {
                this.sessions.delete(pseudonym);
            }
        }
    }
    /**
     * Graceful shutdown function to stop the cleanup interval
     */
    destroy() {
        clearInterval(this.cleanupInterval);
    }
}
exports.default = new SessionTracker();
