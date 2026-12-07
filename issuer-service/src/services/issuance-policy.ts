/**
 * Issuance policy (R-2, option 1 of docs/defect-remediation-plan.md §4).
 *
 * Problem: nullifiers are Poseidon(ms, domain) and the holder picks ms at every issuance, so a
 * banned holder who gets a second credential has fresh nullifiers everywhere. The issuer cannot
 * see ms (blind issuance), but it does vet the holder's identity attributes in plaintext. So:
 *
 *   - a vetted identity may hold at most ONE live credential, and have at most one request
 *     pending; a second request is refused (409);
 *   - after a credential is revoked at the issuer, re-issuance waits a cool-down
 *     (ISSUER_REISSUE_COOLDOWN_DAYS, default 30), refused with 429 + retryAfter until then.
 *
 * This does not make bans permanent — a revoked holder returns after the cool-down with a fresh
 * ms — it bounds how fast bans can be escaped. The lasting fix (an identity-derived ms via an
 * oblivious PRF) is the research direction in the plan.
 *
 * Identities are never stored in clear: the key is HMAC-SHA256(ISSUER_POLICY_SECRET,
 * attribute ‖ normalised value). State is the replay of an append-only log (G-4).
 * Stage 5 wires recordIssued() into /approve and recordRevoked() into issuer-side revocation.
 */
import { createHmac } from 'crypto';
import { AppendLog, MemoryLog, loadSecret, openLog } from 'wallet-sdk';

export type PolicyEvent =
  | { t: 'requested'; idKey: string; requestId: string; at: number }
  | { t: 'rejected'; idKey: string; requestId: string; at: number }
  | { t: 'issued'; idKey: string; credentialRef: string; at: number }
  | { t: 'revoked'; idKey: string; at: number };

interface IdentityState {
  pendingRequestId?: string;
  liveCredential?: string;
  revokedAt?: number;
}

export type PolicyDecision =
  | { ok: true }
  | { ok: false; status: 409 | 429; reason: 'pending' | 'live' | 'cooldown'; message: string; retryAfterSeconds?: number };

export class PolicyConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyConfigError';
  }
}

export interface PolicyOptions {
  secret: string;
  /** which field of the request carries the vetted identity ('subject' = the request's subject) */
  identityAttribute: string;
  cooldownMs: number;
  log?: AppendLog<PolicyEvent>;
}

export class IssuancePolicy {
  private readonly state = new Map<string, IdentityState>();
  private readonly log: AppendLog<PolicyEvent>;

  constructor(private readonly opts: PolicyOptions) {
    this.log = opts.log ?? new MemoryLog<PolicyEvent>();
    for (const e of this.log.load()) this.apply(e);
  }

  get identityAttribute(): string {
    return this.opts.identityAttribute;
  }

  /** The identity value of a request, or null if it lacks one (the request must then be refused). */
  identityOf(body: { subject?: unknown; claim?: Record<string, unknown> }): string | null {
    const a = this.opts.identityAttribute;
    const v = a === 'subject' ? body.subject : body.claim?.[a];
    if (typeof v !== 'string' && typeof v !== 'number') return null;
    const norm = String(v).normalize('NFKC').trim().toLowerCase();
    return norm.length > 0 ? norm : null;
  }

  idKey(identity: string): string {
    return createHmac('sha256', this.opts.secret).update(`${this.opts.identityAttribute}\0${identity}`).digest('hex');
  }

  check(idKey: string, now: number = Date.now()): PolicyDecision {
    const s = this.state.get(idKey) ?? {};
    if (s.liveCredential) return { ok: false, status: 409, reason: 'live', message: 'This identity already holds a live credential; it must be revoked at the issuer first' };
    if (s.pendingRequestId) return { ok: false, status: 409, reason: 'pending', message: 'This identity already has a pending request' };
    if (s.revokedAt !== undefined && now - s.revokedAt < this.opts.cooldownMs) {
      const retryAfterSeconds = Math.ceil((this.opts.cooldownMs - (now - s.revokedAt)) / 1000);
      return { ok: false, status: 429, reason: 'cooldown', message: 'Re-issuance after revocation is in its cool-down period', retryAfterSeconds };
    }
    return { ok: true };
  }

  recordRequested(idKey: string, requestId: string, now = Date.now()): void { this.write({ t: 'requested', idKey, requestId, at: now }); }
  recordRejected(idKey: string, requestId: string, now = Date.now()): void { this.write({ t: 'rejected', idKey, requestId, at: now }); }
  /** Stage 5: call from /approve when the partial signature is returned. */
  recordIssued(idKey: string, credentialRef: string, now = Date.now()): void { this.write({ t: 'issued', idKey, credentialRef, at: now }); }
  /** Stage 5: call when the issuer revokes the identity's credential. Starts the cool-down. */
  recordRevoked(idKey: string, now = Date.now()): void { this.write({ t: 'revoked', idKey, at: now }); }

  private write(e: PolicyEvent): void {
    this.log.append(e); // durable before the state changes
    this.apply(e);
  }

  private apply(e: PolicyEvent): void {
    const s = this.state.get(e.idKey) ?? {};
    if (e.t === 'requested') s.pendingRequestId = e.requestId;
    else if (e.t === 'rejected') { if (s.pendingRequestId === e.requestId) s.pendingRequestId = undefined; }
    else if (e.t === 'issued') { s.pendingRequestId = undefined; s.liveCredential = e.credentialRef; s.revokedAt = undefined; }
    else if (e.t === 'revoked') { s.liveCredential = undefined; s.revokedAt = e.at; }
    this.state.set(e.idKey, s);
  }
}

/**
 * The process-wide policy from configuration: ISSUER_POLICY_SECRET (≥ 32 bytes),
 * ISSUER_IDENTITY_ATTRIBUTE, ISSUER_REISSUE_COOLDOWN_DAYS, HALP_DATA_DIR. Fails closed;
 * NODE_ENV=development falls back to a random secret, identity = the request's `subject`
 * (NOT a vetted identity) and an in-memory log, with warnings.
 */
let current: IssuancePolicy | undefined;
export function issuancePolicy(env: NodeJS.ProcessEnv = process.env): IssuancePolicy {
  if (current) return current;
  const dev = env.NODE_ENV === 'development';
  const secret = loadSecret('ISSUER_POLICY_SECRET', env).value;
  let identityAttribute = env.ISSUER_IDENTITY_ATTRIBUTE;
  if (!identityAttribute) {
    if (!dev) throw new PolicyConfigError('ISSUER_IDENTITY_ATTRIBUTE is required: the claim field holding the vetted identity (e.g. nationalId)');
    identityAttribute = 'subject';
    console.warn('!! ISSUER_IDENTITY_ATTRIBUTE is not set (NODE_ENV=development): using the request subject, which is NOT a vetted identity.');
  }
  if (!/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(identityAttribute)) throw new PolicyConfigError('ISSUER_IDENTITY_ATTRIBUTE must be a field name');
  const days = env.ISSUER_REISSUE_COOLDOWN_DAYS === undefined ? 30 : Number(env.ISSUER_REISSUE_COOLDOWN_DAYS);
  if (!(Number.isFinite(days) && days >= 0 && days <= 3650)) throw new PolicyConfigError('ISSUER_REISSUE_COOLDOWN_DAYS must be a number of days in [0, 3650]');
  current = new IssuancePolicy({ secret, identityAttribute, cooldownMs: days * 86_400_000, log: openLog<PolicyEvent>('issuance-policy', env) });
  return current;
}
