"use strict";
/**
 * Intrusion Detection System (IDS) for HALP
 *
 * Implements threshold-based heuristics to detect and block malicious activity.
 * Monitors:
 * 1. Application-Layer Malfeasance (Sybil & Abuse via pseudonym tracking)
 * 2. Cryptographic Protocol Abuse (Replay flooding, malformed SNARKs via IP tracking)
 */
Object.defineProperty(exports, "__esModule", { value: true });
const events_1 = require("events");
// Thresholds configuration
const THRESHOLDS = {
    // Application-Layer Malfeasance
    MAX_API_REQUESTS_PER_MIN: 50,
    // Cryptographic Protocol Abuse
    MAX_FAILED_PROOFS_STREAK: 5,
    MAX_REPLAY_ATTEMPTS: 3
};
// Expiration for tracked metrics
const METRIC_CLEANUP_MS = 60 * 1000; // 1 minute
class IntrusionDetectionSystem extends events_1.EventEmitter {
    constructor() {
        super();
        // Pseudonym -> Request Rate
        this.requestRates = new Map();
        // IP -> Abuse Tracking
        this.abuseTracking = new Map();
        // Permanently blocked entities
        this.blockedPseudonyms = new Set();
        this.blockedIps = new Set();
        this.cleanupInterval = setInterval(() => this.cleanup(), METRIC_CLEANUP_MS);
    }
    /**
     * Record a successful request associated with a pseudonym
     * Triggers ban if rate limit exceeded
     */
    recordRequest(pseudonym) {
        if (this.blockedPseudonyms.has(pseudonym))
            return;
        const now = Date.now();
        let rate = this.requestRates.get(pseudonym);
        if (!rate || now > rate.resetAt) {
            rate = { count: 1, resetAt: now + 60 * 1000 };
        }
        else {
            rate.count++;
        }
        this.requestRates.set(pseudonym, rate);
        if (rate.count > THRESHOLDS.MAX_API_REQUESTS_PER_MIN) {
            this.triggerPseudonymBan(pseudonym, 'AUTOMATED_RATE_LIMIT', `Exceeded ${THRESHOLDS.MAX_API_REQUESTS_PER_MIN} requests per minute`);
        }
    }
    /**
     * Record a failed SNARK proof from a specific IP
     */
    recordFailedProof(ip) {
        if (this.blockedIps.has(ip))
            return;
        const tracking = this.getOrCreateAbuseTracking(ip);
        tracking.failedProofs++;
        tracking.lastFailedAt = Date.now();
        // Note: We don't have the pseudonym here because the proof failed to verify
        if (tracking.failedProofs >= THRESHOLDS.MAX_FAILED_PROOFS_STREAK) {
            this.triggerIpBlock(ip, `Exceeded ${THRESHOLDS.MAX_FAILED_PROOFS_STREAK} consecutive failed proofs`);
        }
    }
    /**
     * Record a detected replay attempt from a specific IP
     */
    recordReplayAttempt(ip) {
        if (this.blockedIps.has(ip))
            return;
        const tracking = this.getOrCreateAbuseTracking(ip);
        tracking.replayAttempts++;
        tracking.lastFailedAt = Date.now();
        if (tracking.replayAttempts >= THRESHOLDS.MAX_REPLAY_ATTEMPTS) {
            this.triggerIpBlock(ip, `Detected ${THRESHOLDS.MAX_REPLAY_ATTEMPTS} replay attempts`);
        }
    }
    /**
     * Check if a pseudonym is currently blocked
     */
    shouldBlockPseudonym(pseudonym) {
        return this.blockedPseudonyms.has(pseudonym);
    }
    /**
     * Check if an IP address is currently blocked
     */
    shouldBlockIp(ip) {
        return this.blockedIps.has(ip);
    }
    /**
     * Get overall IDS statistics for admin dashboard
     */
    getStats() {
        return {
            trackedPseudonyms: this.requestRates.size,
            trackedIps: this.abuseTracking.size,
            blockedPseudonyms: this.blockedPseudonyms.size,
            blockedIps: this.blockedIps.size
        };
    }
    getOrCreateAbuseTracking(ip) {
        let tracking = this.abuseTracking.get(ip);
        if (!tracking || Date.now() - tracking.lastFailedAt > METRIC_CLEANUP_MS) {
            tracking = { failedProofs: 0, replayAttempts: 0, lastFailedAt: Date.now() };
            this.abuseTracking.set(ip, tracking);
        }
        return tracking;
    }
    triggerPseudonymBan(pseudonym, reason, details) {
        console.log(`[IDS] Triggering ban for pseudonym ${pseudonym.substring(0, 16)}... Reason: ${reason}`);
        this.blockedPseudonyms.add(pseudonym);
        // Emit event so the RevocationManager can pick it up
        this.emit('ban-triggered', {
            pseudonym,
            reason,
            details,
            timestamp: Date.now()
        });
    }
    triggerIpBlock(ip, details) {
        console.log(`[IDS] Blocking IP ${ip}. Reason: ${details}`);
        this.blockedIps.add(ip);
        // IP blocks are typically handled at the infrastructure layer,
        // but the app can also reject requests early based on this set.
    }
    cleanup() {
        const now = Date.now();
        for (const [pseudonym, rate] of this.requestRates.entries()) {
            if (now > rate.resetAt) {
                this.requestRates.delete(pseudonym);
            }
        }
        for (const [ip, tracking] of this.abuseTracking.entries()) {
            if (now - tracking.lastFailedAt > METRIC_CLEANUP_MS) {
                this.abuseTracking.delete(ip);
            }
        }
    }
    destroy() {
        clearInterval(this.cleanupInterval);
    }
}
exports.default = new IntrusionDetectionSystem();
