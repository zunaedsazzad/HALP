/**
 * Login checks for the Stack N verifier: verifyLoginRequest() runs §10 steps 2–6 and is shared
 * by the self-revoke route (G-2) and Stage 6's /proof/verify/hybrid.
 * The nonce guard and the registry check were kept from the removed Stack L hybrid-verifier
 * (git tag `stack-l-final`).
 */

import * as snarkjs from 'snarkjs';
import { AuthOrchestrator, BbsNoble, PoseidonHash, AppendLog, MemoryLog } from 'wallet-sdk';
import { storeLog } from './stores';
import { verifierDomain } from './verifier-domain';
import type { ChallengeManager } from './challenge-manager';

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

/** Single-use sessionNonce tracking (replay protection), 10-minute window. Defense in depth
 *  since G-5: the single-use challenge bound into the proof is the primary replay protection. */
export class NonceReplayGuard {
  private seen = new Map<string, number>();
  private readonly ttlMs: number;
  private timer: NodeJS.Timeout;

  /** With a log (G-4) the used nonces of the last `ttlMs` survive a restart. */
  constructor(ttlMs = 10 * 60 * 1000, private readonly log: AppendLog<{ nonce: string; at: number }> = new MemoryLog()) {
    this.ttlMs = ttlMs;
    const now = Date.now();
    for (const r of log.load()) if (now - r.at <= ttlMs) this.seen.set(r.nonce, r.at);
    this.timer = setInterval(() => this.cleanup(), 60 * 1000);
    this.timer.unref();
  }

  /** True on first sight (and records it, durably); false for a replay. */
  checkAndRecord(nonce: string): boolean {
    if (this.seen.has(nonce)) return false;
    const at = Date.now();
    this.log.append({ nonce, at });
    this.seen.set(nonce, at);
    return true;
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [nonce, ts] of this.seen) if (now - ts > this.ttlMs) this.seen.delete(nonce);
  }
}


/**
 * Check nullifier revocation and the claimed registry root against ONE snapshot of THIS
 * domain's tree (G-1b: /nullifiers/check returns `currentRoot` with `used`), so there is no
 * TOCTOU gap between the two. Fails closed if the registry is unreachable.
 */
export async function atomicNullifierAndRootCheck(
  nullifier: string,
  claimedRoot: string,
  domainHashHex: string,
  registryUrl: string = REGISTRY_SERVICE_URL,
): Promise<{ nullifierFresh: boolean; rootValid: boolean; error?: string }> {
  try {
    const response = await fetch(`${registryUrl}/nullifiers/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nullifier, domainHash: domainHashHex }),
      signal: AbortSignal.timeout(2000),
    });
    if (!response.ok) throw new Error(`Registry returned ${response.status}`);
    const data: any = await response.json();
    return { nullifierFresh: !data.used, rootValid: data.currentRoot === claimedRoot };
  } catch {
    return { nullifierFresh: false, rootValid: false, error: 'Registry service unavailable' };
  }
}

// ── The verifier pipeline (§10 steps 2–6), shared by Stage 6 login and self-revoke (G-5, G-2) ──


export type IssuerKey = ReturnType<typeof BbsNoble.ser.g2FromHex>;

/**
 * Trusted issuer keys (the verifier's PINNED trust store): ISSUER_PUBLIC_KEYS = comma-separated
 * compressed G2 hex. Proofs are never checked against a key taken from the request. Throws if
 * unset or malformed: verification fails closed without a trust store.
 */
export function loadTrustedIssuers(env: NodeJS.ProcessEnv = process.env): IssuerKey[] {
  const raw = (env.ISSUER_PUBLIC_KEYS || '').trim();
  if (!raw) throw new Error('ISSUER_PUBLIC_KEYS is not configured: no credential can be verified');
  return raw.split(',').map((h, i) => {
    const hex = h.trim().toLowerCase();
    if (!/^[0-9a-f]{192}$/.test(hex)) throw new Error(`ISSUER_PUBLIC_KEYS[${i}] is not a 96-byte compressed G2 key`);
    try {
      return BbsNoble.ser.g2FromHex(hex);
    } catch {
      throw new Error(`ISSUER_PUBLIC_KEYS[${i}] is not a valid G2 point`);
    }
  });
}

export interface VerifyRequestDeps {
  challenges: Pick<ChallengeManager, 'consume'>;
  nonces: NonceReplayGuard;
  issuers: IssuerKey[];
  vk: object;
  /** canonical VERIFIER_DOMAIN */
  domain: string;
  purpose: AuthOrchestrator.AuthPurpose;
  /** step 6; defaults to the registry service (this domain's tree) */
  registryCheck?: (nullifierHex: string, rootHex: string, domainHashHex: string) => Promise<{ nullifierFresh: boolean; rootValid: boolean; error?: string }>;
}

export type VerifyRequestResult =
  | { ok: true; nullifier: string; pseudonym: string; sessionNonce: string }
  | { ok: false; status: number; reason: string };

const hex64 = (dec: string) => BigInt(dec).toString(16).padStart(64, '0');

/**
 * Verify one login (or self-revocation) request: { challengeId, package (wire), proof, publicSignals }.
 *   2. consume the challenge FIRST (single use, before anything expensive); its domain must be ours
 *   3. strict package parse; the package must answer this challengeId; sessionNonce single-use
 *   4. verifyLogin with the verifier's OWN challenge record, Poseidon(VERIFIER_DOMAIN), and each
 *      PINNED issuer key (G-5, G-11, G-12)
 *   5. groth16.verify
 *   6. registry: nullifier not revoked, root current
 * Returns the nullifier from the VERIFIED public signals (never a client-supplied value).
 */
export async function verifyLoginRequest(body: unknown, deps: VerifyRequestDeps): Promise<VerifyRequestResult> {
  const fail = (status: number, reason: string): VerifyRequestResult => ({ ok: false, status, reason });
  if (typeof body !== 'object' || body === null) return fail(400, 'body');
  const req = body as Record<string, unknown>;

  const cv = deps.challenges.consume(req.challengeId);
  if (!cv.valid) return fail(401, 'challenge');
  const record = cv.challenge;
  if (record.domain !== deps.domain) return fail(401, 'challenge-domain');

  let pkg: AuthOrchestrator.AuthPackage;
  try {
    pkg = AuthOrchestrator.parseAuthPackage(req.package);
  } catch {
    return fail(400, 'package');
  }
  if (pkg.challengeId !== record.challengeId) return fail(401, 'challenge-mismatch');
  if (pkg.purpose !== deps.purpose) return fail(401, 'purpose');
  if (!Array.isArray(req.publicSignals) || typeof req.proof !== 'object' || req.proof === null) return fail(400, 'proof');
  if (!deps.nonces.checkAndRecord(pkg.sessionNonce)) return fail(401, 'replay');

  const expected = {
    challengeId: record.challengeId,
    challenge: record.challenge,
    registryRoot: record.registryRoot,
    purpose: deps.purpose,
    domainHash: await PoseidonHash.domainHashAsync(deps.domain),
  };
  let accepted = false;
  let reason = 'issuer';
  for (const pk of deps.issuers) {
    const r = AuthOrchestrator.verifyLogin(pk, pkg, req.publicSignals as string[], expected);
    if (r.ok) { accepted = true; break; }
    reason = r.reason ?? 'login';
  }
  if (!accepted) return fail(401, reason);

  let snarkOk = false;
  try {
    snarkOk = await snarkjs.groth16.verify(deps.vk as any, req.publicSignals as string[], req.proof as any);
  } catch {
    snarkOk = false;
  }
  if (!snarkOk) return fail(401, 'groth16');

  const ps = req.publicSignals as string[];
  const nullifier = hex64(ps[PUBLIC_SIGNAL_ORDER.indexOf('nullifier')]);
  const root = hex64(ps[PUBLIC_SIGNAL_ORDER.indexOf('registryRoot')]);
  const dhHex = expected.domainHash.toString(16).padStart(64, '0');
  const reg = await (deps.registryCheck ?? atomicNullifierAndRootCheck)(nullifier, root, dhHex);
  if (reg.error) return fail(503, 'registry');
  if (!reg.rootValid) return fail(401, 'stale-root');
  if (!reg.nullifierFresh) return fail(403, 'revoked');

  return { ok: true, nullifier, pseudonym: pkg.pseudonym, sessionNonce: pkg.sessionNonce };
}

let sharedNonces: NonceReplayGuard | undefined;
/** One nonce guard per process, shared by every route that verifies proofs. */
export function getSharedNonceGuard(): NonceReplayGuard {
  if (!sharedNonces) sharedNonces = new NonceReplayGuard(undefined, storeLog('nonces'));
  return sharedNonces;
}
