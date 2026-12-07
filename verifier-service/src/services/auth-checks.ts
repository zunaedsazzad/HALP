/**
 * Login checks for the Stack N verifier route (Stage 6: verifyLogin + groth16.verify).
 * The nonce guard and the registry check were kept from the removed Stack L hybrid-verifier
 * (git tag `stack-l-final`).
 */

import { AuthOrchestrator, PoseidonHash } from 'wallet-sdk';
import { verifierDomain } from './verifier-domain';

const REGISTRY_SERVICE_URL = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003';

/**
 * Public-signal order of circuits/halp-auth.circom (HalpAuth(20,129)), from the SDK (single
 * source of truth). Index 6 is the PUBLIC domainHash since G-11 (it was bbsFingerprint).
 */
export const PUBLIC_SIGNAL_ORDER = AuthOrchestrator.PUBLIC_SIGNAL_ORDER;

/**
 * The domainHash this verifier expects: Poseidon(canonical VERIFIER_DOMAIN), with the same
 * canonicalization and chunking as the wallet (PoseidonHash.domainHash). Pass it to
 * AuthOrchestrator.verifyLogin, which rejects a proof whose public domainHash or
 * Fiat–Shamir domainHash differs (G-11). It takes no argument on purpose: the domain is
 * configuration, never a value from the request or from the stored challenge (G-12).
 */
export async function expectedDomainHash(): Promise<bigint> {
  return PoseidonHash.domainHashAsync(verifierDomain());
}

/** Single-use sessionNonce tracking (replay protection), 10-minute window. */
export class NonceReplayGuard {
  private seen = new Map<string, number>();
  private readonly ttlMs: number;
  private timer: NodeJS.Timeout;

  constructor(ttlMs = 10 * 60 * 1000) {
    this.ttlMs = ttlMs;
    this.timer = setInterval(() => this.cleanup(), 60 * 1000);
    this.timer.unref();
  }

  /** True on first sight (and records it); false for a replay. */
  checkAndRecord(nonce: string): boolean {
    if (this.seen.has(nonce)) return false;
    this.seen.set(nonce, Date.now());
    return true;
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [nonce, ts] of this.seen) if (now - ts > this.ttlMs) this.seen.delete(nonce);
  }
}

/**
 * Check nullifier revocation and the claimed registry root against ONE registry
 * snapshot (/nullifiers/check returns `currentRoot` with `used`), so there is no
 * TOCTOU gap between the two. Fails closed if the registry is unreachable.
 */
export async function atomicNullifierAndRootCheck(
  nullifier: string,
  claimedRoot: string,
  registryUrl: string = REGISTRY_SERVICE_URL,
): Promise<{ nullifierFresh: boolean; rootValid: boolean; error?: string }> {
  try {
    const response = await fetch(`${registryUrl}/nullifiers/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nullifier }),
    });
    if (!response.ok) throw new Error(`Registry returned ${response.status}`);
    const data: any = await response.json();
    return { nullifierFresh: !data.used, rootValid: data.currentRoot === claimedRoot };
  } catch {
    return { nullifierFresh: false, rootValid: false, error: 'Registry service unavailable' };
  }
}
