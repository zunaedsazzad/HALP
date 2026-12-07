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

export interface SessionRecord {
  pseudonym: string;
  nullifier: string;
  domain: string;
  lastActiveAt: number;
}

import { AppendLog } from 'wallet-sdk';
import { storeLog } from './stores';

export class SessionTracker {
  private log: AppendLog<SessionRecord> | undefined;
  /** Lazy (G-4): read the 'sessions' log at first use, after app.ts configured the stores. */
  private loaded(): Map<string, SessionRecord> {
    if (!this.log) {
      this.log = storeLog<SessionRecord>('sessions');
      const now = Date.now();
      for (const r of this.log.load()) if (now - r.lastActiveAt <= this.TTL_MS) this.sessions.set(r.pseudonym, r);
    }
    return this.sessions;
  }

  // Map of pseudonym -> SessionRecord
  private sessions: Map<string, SessionRecord> = new Map();
  // Default TTL: 24 hours
  private readonly TTL_MS = 24 * 60 * 60 * 1000;
  private cleanupInterval: NodeJS.Timeout;

  constructor() {
    // Run cleanup every hour
    this.cleanupInterval = setInterval(() => this.cleanup(), 60 * 60 * 1000);
    this.cleanupInterval.unref();
  }

  /**
   * Record a successful authentication session
   */
  recordSession(pseudonym: string, nullifier: string, domain: string): void {
    const rec = { pseudonym, nullifier, domain, lastActiveAt: Date.now() };
    this.loaded();
    this.log!.append(rec);
    this.sessions.set(pseudonym, rec);
  }

  /**
   * Look up a nullifier by its associated pseudonym
   */
  getNullifierByPseudonym(pseudonym: string): string | null {
    const record = this.loaded().get(pseudonym);
    return record ? record.nullifier : null;
  }

  /**
   * Get full session record by pseudonym
   */
  getSessionByPseudonym(pseudonym: string): SessionRecord | null {
    return this.loaded().get(pseudonym) || null;
  }

  /**
   * Update the last active timestamp for a pseudonym
   */
  updateActivity(pseudonym: string): void {
    const record = this.loaded().get(pseudonym);
    if (record) {
      record.lastActiveAt = Date.now();
      this.log!.append({ ...record });
    }
  }

  /**
   * Get all active sessions (for admin purposes)
   */
  getAllSessions(): SessionRecord[] {
    this.loaded();
    this.cleanup(); // Clean before returning
    return Array.from(this.sessions.values());
  }

  /**
   * Remove expired sessions
   */
  private cleanup(): void {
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
  destroy(): void {
    clearInterval(this.cleanupInterval);
  }
}

export default new SessionTracker();
