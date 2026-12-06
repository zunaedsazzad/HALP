/**
 * Crypto-agnostic login checks, kept from the removed Stack L hybrid-verifier
 * (git tag `stack-l-final`, verifier-service/src/services/hybrid-verifier.ts) for the
 * Stack N verifier route (Stage 6: verifyAuth + groth16.verify).
 */

const REGISTRY_SERVICE_URL = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003';

/**
 * Public-signal order of circuits/halp-auth.circom (HalpAuth(20,129)).
 * Stack N: commitmentX/Y = Leg C's fresh C_bj, bbsFingerprint = 0 (snarkLegBInputs).
 */
export const PUBLIC_SIGNAL_ORDER = [
  'pseudonym',
  'nullifier',
  'commitmentX',
  'commitmentY',
  'registryRoot',
  'challenge',
  'bbsFingerprint',
  'sessionNonce',
] as const;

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
