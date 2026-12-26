/**
 * Login checks for the Stack N verifier: verifyLoginRequest() runs §10 steps 2–6 and is shared
 * by the self-revoke route (G-2) and Stage 6's /proof/verify/hybrid.
 * The nonce guard was kept from the removed Stack L hybrid-verifier (git tag `stack-l-final`).
 */

import { AuthOrchestrator, BbsNoble, Groth16Committed, IdScope, PoseidonHash, AppendLog, MemoryLog, canonicalNullifier, isDay } from 'wallet-sdk';
import { storeLog } from './stores';
import { verifierDomain } from './verifier-domain';
import type { AuthChallenge, ChallengeManager } from './challenge-manager';
import { dailyBans } from './daily-bans';

const REGISTRY_SERVICE_URL = process.env.REGISTRY_SERVICE_URL || 'http://localhost:3003';

/**
 * Public-input order of circuits/halp-auth.circom (template HalpAuth), from the SDK (single source of
 * truth). The last one, masterSecret, is committed (D): it is never sent, and the verifier
 * rebuilds the other five itself.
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


/** How long the verifier waits for the registry before refusing the login. */
export const REGISTRY_TIMEOUT_MS = 2000;

export type BanCheckResult = { banned: boolean; error?: undefined } | { banned?: undefined; error: string };

/**
 * Is `nullifier` in THIS domain's ban list? This lookup is the only revocation check there is:
 * the circuit does not prove non-membership (2026-12-23). So it fails closed: unreachable,
 * slow, non-200, not JSON, or an answer whose `used` is not a boolean → `error`, and the login
 * is refused. An absent field must never read as "not banned".
 */
export async function registryBanCheck(
  nullifier: string,
  domainHashHex: string,
  registryUrl: string = REGISTRY_SERVICE_URL,
): Promise<BanCheckResult> {
  try {
    const response = await fetch(`${registryUrl}/nullifiers/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nullifier, domainHash: domainHashHex }),
      signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS),
    });
    if (!response.ok) throw new Error(`Registry returned ${response.status}`);
    const data: any = await response.json();
    if (typeof data?.used !== 'boolean') throw new Error('Registry answer has no boolean "used"');
    return { banned: data.used };
  } catch (e) {
    return { error: e instanceof Error ? e.message : 'Registry service unavailable' };
  }
}

/** The ban list for daily IDs: this verifier's own store (daily-bans.ts), never the registry. */
export async function dailyBanCheck(nullifier: string, contextHashHex: string, day: number): Promise<BanCheckResult> {
  try {
    return dailyBans().check(day, contextHashHex, nullifier);
  } catch (e) {
    return { error: e instanceof Error ? e.message : 'daily ban list unavailable' };
  }
}

/**
 * The ID type and day a consumed challenge record stands for, or undefined if it is not one this
 * verifier can have issued with its configured type. The day comes from the RECORD, not from the clock,
 * so a login that crosses midnight is checked against the day of its challenge.
 */
function recordScope(record: AuthChallenge, configured: IdScope): { idScope: 'permanent'; day?: undefined } | { idScope: 'daily'; day: number } | undefined {
  const idScope: IdScope = record.idScope ?? 'permanent';
  if (idScope !== configured) return undefined;
  if (idScope === 'daily') return isDay(record.day) ? { idScope, day: record.day } : undefined;
  return record.day === undefined ? { idScope } : undefined;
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
  /** the pinned, checked Groth16 key (SnarkVerifier.getCommittedKey / Groth16Committed.loadVerifierKey) */
  key: Groth16Committed.CommittedKey;
  /** canonical VERIFIER_DOMAIN */
  domain: string;
  purpose: AuthOrchestrator.AuthPurpose;
  /**
   * This verifier's ID type (verifierIdScope()); default permanent. A challenge record of the other
   * type is refused, so a daily verifier that forgets to pass it accepts nothing.
   */
  idScope?: IdScope;
  /**
   * step 6; defaults to the registry service (this domain's ban list), or to dailyBanCheck for daily
   * IDs. For daily IDs the second value is contextHash and the third is the day of the challenge.
   */
  banCheck?: (nullifierHex: string, domainHashHex: string, day?: number) => Promise<BanCheckResult>;
}

export type VerifyRequestResult =
  /** `day` is set for a daily ID only: the day of the challenge, which the nullifier belongs to */
  | { ok: true; nullifier: string; pseudonym: string; sessionNonce: string; idScope: IdScope; day?: number }
  | { ok: false; status: number; reason: string };

/**
 * Verify one login (or self-revocation) request: exactly { challengeId, package (wire v2) }.
 *   2. consume the challenge FIRST (single use, before anything expensive); its domain and its ID type
 *      must be ours
 *   3. strict request and package parse: a request that still carries `publicSignals` (or any other
 *      field) is refused with 400, and so is any public value ≥ q; the package must answer this
 *      challengeId; sessionNonce single-use
 *   4–5. AuthOrchestrator.verifyLogin with the verifier's OWN challenge record,
 *      Poseidon(VERIFIER_DOMAIN) — or contextHash(VERIFIER_DOMAIN, day of the record) for daily
 *      IDs — each PINNED issuer key and the PINNED Groth16 key: Leg A, the
 *      D-link and the committed-input Groth16 check, with the five public values rebuilt from the
 *      package (G-5, G-11, G-12)
 *   6. ban list: the nullifier is not revoked in this domain; for a daily ID, not on that day
 *      (fails closed)
 * Returns the nullifier of the VERIFIED package (the value the Groth16 proof is for).
 */
export async function verifyLoginRequest(body: unknown, deps: VerifyRequestDeps): Promise<VerifyRequestResult> {
  const fail = (status: number, reason: string): VerifyRequestResult => ({ ok: false, status, reason });
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return fail(400, 'body');
  const req = body as Record<string, unknown>;

  const cv = deps.challenges.consume(req.challengeId);
  if (!cv.valid) return fail(401, 'challenge');
  const record = cv.challenge;
  if (record.domain !== deps.domain) return fail(401, 'challenge-domain');
  const scope = recordScope(record, deps.idScope ?? 'permanent');
  if (!scope) return fail(401, 'challenge-scope');

  // Since A1 the client never sends public signals (they would hold ms) or a separate proof.
  if ('publicSignals' in req) return fail(400, 'publicSignals');
  if (Object.keys(req).sort().join(',') !== 'challengeId,package') return fail(400, 'request');

  let pkg: AuthOrchestrator.AuthPackage;
  try {
    pkg = AuthOrchestrator.parseAuthPackage(req.package);
  } catch {
    return fail(400, 'package');
  }
  if (pkg.challengeId !== record.challengeId) return fail(401, 'challenge-mismatch');
  if (pkg.purpose !== deps.purpose) return fail(401, 'purpose');
  if (!deps.key) return fail(503, 'key');
  if (!deps.nonces.checkAndRecord(pkg.sessionNonce)) return fail(401, 'replay');

  const expected = {
    challengeId: record.challengeId,
    challenge: record.challenge,
    purpose: deps.purpose,
    domainHash: PoseidonHash.scopeHash(deps.domain, scope.idScope, scope.day),
  };
  let accepted: AuthOrchestrator.AuthVerifyResult | undefined;
  let reason = 'issuer';
  for (const pk of deps.issuers) {
    const r = await AuthOrchestrator.verifyLogin(pk, pkg, expected, deps.key);
    if (r.ok) { accepted = r; break; }
    reason = r.reason ?? 'login';
  }
  if (!accepted) return fail(401, reason);

  // The one spelling the ban list is keyed by: the verified package's nullifier (parse refused
  // values >= q, and the Groth16 check was for exactly this value).
  let nullifier: string;
  try {
    nullifier = canonicalNullifier(accepted.nullifier);
  } catch {
    return fail(401, 'nullifier');
  }
  const dhHex = expected.domainHash.toString(16).padStart(64, '0');
  const ban = deps.banCheck ? await deps.banCheck(nullifier, dhHex, scope.day)
    : scope.idScope === 'daily' ? await dailyBanCheck(nullifier, dhHex, scope.day)
    : await registryBanCheck(nullifier, dhHex);
  if (ban.error !== undefined) return fail(503, 'registry');
  if (ban.banned !== false) return fail(403, 'revoked');

  return {
    ok: true, nullifier, pseudonym: pkg.pseudonym, sessionNonce: pkg.sessionNonce,
    idScope: scope.idScope, ...(scope.day === undefined ? {} : { day: scope.day }),
  };
}

let sharedNonces: NonceReplayGuard | undefined;
/** One nonce guard per process, shared by every route that verifies proofs. */
export function getSharedNonceGuard(): NonceReplayGuard {
  if (!sharedNonces) sharedNonces = new NonceReplayGuard(undefined, storeLog('nonces'));
  return sharedNonces;
}
