/**
 * Revocation Manager
 * 
 * Orchestrates the ban lifecycle by translating application-layer identities
 * (pseudonyms) into cryptographic revocations (nullifiers in the registry's ban list).
 */

import sessionTracker from './session-tracker';
import ids from './intrusion-detection';
import { randomUUID } from 'crypto';
import { AppendLog, PoseidonHash, canonicalNullifier, signRegistryWrite } from 'wallet-sdk';
import { storeLog } from './stores';
import { registrySigningKey } from './registry-key';
import { verifierDomain } from './verifier-domain';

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
  /** why the registry write failed, when it did */
  registryError?: string;
}

export class RevocationManager {
  private registryServiceUrl: string;
  // Revocation audit trail, persisted in the 'revocations' log (G-4) and read lazily.
  private auditLog: Map<string, RevocationRecord> = new Map();
  private log: AppendLog<RevocationRecord> | undefined;
  private records(): Map<string, RevocationRecord> {
    if (!this.log) {
      this.log = storeLog<RevocationRecord>('revocations');
      for (const r of this.log.load()) this.auditLog.set(r.id, r);
    }
    return this.auditLog;
  }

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
   * Revoke access for a specific nullifier by adding it to this domain's ban list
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
    let registryError: string | undefined;

    // G-1b: the registry accepts only writes signed by THIS domain's verifier key, into THIS
    // domain's ban list. The nullifier is normalised first (G-1a); anything else fails closed.
    try {
      const nf = canonicalNullifier(nullifier);
      const domainHash = (await PoseidonHash.domainHashAsync(verifierDomain())).toString(16).padStart(64, '0');
      const body = signRegistryWrite(registrySigningKey().key, { domainHash, nullifier: nf, reason });
      nullifier = nf;
      const response = await fetch(`${this.registryServiceUrl}/nullifiers/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(3000),
      });
      if (response.ok || response.status === 409) {
        // 409: already in this domain's ban list — the ban holds.
        registryTxSuccess = true;
        console.log(`  ✓ Nullifier ${response.status === 409 ? 'was already' : 'is now'} in this domain's ban list.`);
      } else {
        registryError = `registry answered ${response.status}`;
        console.error(`  ✗ ${registryError}:`, await response.text().catch(() => ''));
      }
    } catch (error) {
      registryError = error instanceof Error ? error.message : 'registry unreachable';
      console.error(`  ✗ Revocation not written: ${registryError}`);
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
      registryTxSuccess,
      ...(registryError ? { registryError } : {}),
    };

    this.records();
    this.log!.append(record);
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
    return Array.from(this.records().values()).sort((a, b) => b.revokedAt - a.revokedAt);
  }

  getRevocationById(id: string): RevocationRecord | null {
    return this.records().get(id) || null;
  }
}

// Single instance
export default new RevocationManager();
