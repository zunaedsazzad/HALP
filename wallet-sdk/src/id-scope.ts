/**
 * id-scope.ts — the wallet's side of permanent and daily IDs (docs/daily-ids.md).
 *
 * loginTarget() turns "the website I am connected to" and its challenge into the one value a login
 * is made for. It is the only thing a wallet should call before proveAuth:
 *
 *   1. domain   from the website's https origin, never from the challenge (loginDomain, G-12);
 *   2. ID type  `idScope` of the challenge: absent or "permanent", or "daily";
 *   3. day      from the wallet's own clock; the challenge's day is only checked (loginDay);
 *   4. pin      the first ID type a website gets is the only one it can get (IdScopePins).
 *
 * Why the pin: a website that saw daily IDs and then asks for the permanent ID links every later
 * day to it (and, with the session, the days it already saw). So the type is fixed at first use and
 * only the user can change it, with IdScopePins.reset(). The pin is on disk before the wallet
 * proves anything.
 *
 * One login shows one ID: proveAuth takes ONE `domainHash`, and P, Nf, the transcript and the
 * circuit all use it.
 */
import { DomainError, IdScope, canonicalizeDomain, loginDay, loginDomain } from './domain';
import { PoseidonHash } from './poseidon-hash';
import { AppendLog, MemoryLog, StorageError } from './storage';

/** The website asks for another ID type than the one it already got. */
export class IdScopeMismatchError extends DomainError {
  constructor(readonly domain: string, readonly pinned: IdScope, readonly requested: IdScope) {
    super(
      `refusing to prove: "${domain}" got ${pinned} IDs from this wallet and now asks for a ${requested} ID. ` +
        'Only the user can change this (IdScopePins.reset).',
    );
    this.name = 'IdScopeMismatchError';
  }
}

export type IdScopeEvent =
  | { op: 'pin'; domain: string; idScope: IdScope; at: number }
  | { op: 'reset'; domain: string; at: number };

const isScope = (x: unknown): x is IdScope => x === 'permanent' || x === 'daily';

/**
 * The ID type of every website this wallet has logged in to, over an append-only log (storage.ts:
 * openLog('id-scopes') → HALP_DATA_DIR/id-scopes.jsonl). Without a log the pins live in memory.
 */
export class IdScopePins {
  private readonly pins = new Map<string, IdScope>();

  constructor(private readonly log: AppendLog<IdScopeEvent> = new MemoryLog<IdScopeEvent>()) {
    log.load().forEach((e, i) => {
      const bad = (): never => { throw new StorageError(`${log.location}: record ${i + 1} is not an ID-type pin (refusing to start)`); };
      let domain = '';
      try { domain = canonicalizeDomain(e?.domain); } catch { bad(); }
      if (domain !== e.domain) bad();
      if (e.op === 'pin' && isScope(e.idScope)) this.pins.set(domain, e.idScope);
      else if (e.op === 'reset') this.pins.delete(domain);
      else bad();
    });
  }

  get(domain: string): IdScope | undefined {
    return this.pins.get(canonicalizeDomain(domain));
  }

  /** Every pinned website, for the wallet's settings page. */
  list(): Array<{ domain: string; idScope: IdScope }> {
    return [...this.pins].map(([domain, idScope]) => ({ domain, idScope }));
  }

  /** Pin on first use; afterwards only the same type passes (IdScopeMismatchError otherwise). */
  pin(domain: string, idScope: IdScope): void {
    const d = canonicalizeDomain(domain);
    const have = this.pins.get(d);
    if (have === idScope) return;
    if (have !== undefined) throw new IdScopeMismatchError(d, have, idScope);
    this.log.append({ op: 'pin', domain: d, idScope, at: Date.now() }); // on disk before the ID leaves
    this.pins.set(d, idScope);
  }

  /**
   * The USER lets this website have another ID type. Never call it because a website asked, and do
   * not expose it over HTTP without authentication. Returns false when nothing was pinned.
   */
  reset(domain: string): boolean {
    const d = canonicalizeDomain(domain);
    if (!this.pins.has(d)) return false;
    this.log.append({ op: 'reset', domain: d, at: Date.now() });
    return this.pins.delete(d);
  }
}

/** What one login is made for. `contextHash` goes into proveAuth as `domainHash`. */
export interface LoginTarget {
  domain: string;
  idScope: IdScope;
  /** daily IDs only */
  day?: number;
  /** permanent: domainHash(domain); daily: contextHash(domain, day) */
  contextHash: bigint;
}

/**
 * Decide what this login proves for, or refuse. `verifierUrl` is the address the wallet is connected
 * to; `challenge` is the website's answer to POST /auth/challenge. Throws DomainMismatchError,
 * DayMismatchError, IdScopeMismatchError or DomainError. Nothing is pinned when it refuses.
 */
export function loginTarget(
  verifierUrl: string,
  challenge: { domain?: unknown; idScope?: unknown; day?: unknown },
  pins: IdScopePins,
  nowMs: number = Date.now(),
): LoginTarget {
  if (!pins) throw new DomainError('loginTarget: the ID-type pins are required');
  const domain = loginDomain(verifierUrl, challenge);
  // A verifier with permanent IDs sends no idScope (its answer is what it was before daily IDs).
  const idScope = challenge?.idScope ?? 'permanent';
  if (!isScope(idScope)) throw new DomainError('challenge: idScope must be "permanent" or "daily"');
  if (idScope === 'permanent') {
    if (challenge?.day !== undefined && challenge.day !== null) throw new DomainError('challenge: a permanent ID has no day');
    pins.pin(domain, idScope);
    return { domain, idScope, contextHash: PoseidonHash.scopeHash(domain, idScope) };
  }
  const day = loginDay(challenge.day, nowMs);
  pins.pin(domain, idScope);
  return { domain, idScope, day, contextHash: PoseidonHash.scopeHash(domain, idScope, day) };
}
