/**
 * Revocation Manager
 * 
 * Orchestrates the ban lifecycle by translating application-layer identities
 * (pseudonyms) into cryptographic revocations (nullifiers in the IMT).
 */

import sessionTracker from './session-tracker';
import ids from './intrusion-detection';
import { randomUUID } from 'crypto';

export type RevocationType = 
  | 'AUTOMATED_RATE_LIMIT' 
  | 'AUTOMATED_PROOF_ABUSE' 
  | 'MANUAL_ADMIN' 
  | 'SELF_REVOKE';

export interface RevocationRecord {
  id: string;
  nullifier: string;
  pseudonym: string | null; // Null if self-revoked and not active in session tracker
  domain: string;
  reason: RevocationType;
  details: string;
  revokedAt: number;
  revokedBy: string; // e.g. 'ids-automated', 'admin-user-id'
  registryTxSuccess: boolean;
}

class RevocationManager {
  private registryServiceUrl: string;
  // In-memory audit log for demonstration. Production should use DB.
  private auditLog: Map<string, RevocationRecord> = new Map();

  constructor(registryServiceUrl: string = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003') {
    this.registryServiceUrl = registryServiceUrl;

    // Wire up IDS automated bans
    ids.on('ban-triggered', async (event) => {
      console.log(`[RevocationManager] Received auto-ban request for pseudonym: ${event.pseudonym}`);
      await this.revokeByPseudonym(
        event.pseudonym,
        event.reason as RevocationType,
        event.details,
        'ids-automated'
      );
    });
  }

  /**
   * Revoke access for a specific nullifier by adding it to the Indexed Merkle Tree
   */
  async revoke(
    nullifier: string,
    pseudonym: string | null,
    domain: string,
    reason: RevocationType,
    details: string,
    revokedBy: string
  ): Promise<RevocationRecord> {
    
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
      } else {
        const errorData = await response.json();
        // If it's 409 Conflict, it means the nullifier is already in the tree. We consider that a success for our purposes.
        if (response.status === 409) {
          registryTxSuccess = true;
          console.log(`  ✓ Nullifier was already present in Indexed Merkle Tree.`);
        } else {
           console.error(`  ✗ Registry service returned error:`, errorData);
        }
      }
    } catch (error) {
      console.error(`  ✗ Could not communicate with registry service:`, error);
    }

    const record: RevocationRecord = {
      id: randomUUID(),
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
  async revokeByPseudonym(
    pseudonym: string,
    reason: RevocationType,
    details: string,
    revokedBy: string
  ): Promise<RevocationRecord | null> {
    console.log(`\n[RevocationManager] Attempting to revoke pseudonym: ${pseudonym.substring(0, 24)}...`);
    
    const session = sessionTracker.getSessionByPseudonym(pseudonym);
    
    if (!session) {
      console.log(`  ✗ Failed to find active nullifier mapping for pseudonym. Cannot execute cryptographic ban.`);
      return null;
    }

    return await this.revoke(
      session.nullifier,
      session.pseudonym,
      session.domain,
      reason,
      details,
      revokedBy
    );
  }

  getRevocationHistory(): RevocationRecord[] {
    return Array.from(this.auditLog.values()).sort((a, b) => b.revokedAt - a.revokedAt);
  }

  getRevocationById(id: string): RevocationRecord | null {
    return this.auditLog.get(id) || null;
  }
}

// Single instance
export default new RevocationManager();
