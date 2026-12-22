/**
 * The revocation registry: one ban list per domainHash, authenticated writes, an append-only
 * hash-chained audit log, and restart persistence (G-1b, G-4).
 *
 * Before G-1b: ONE global list that anyone could write to (POST /nullifiers/register had no
 * auth), in memory only, so (a) anyone who saw a nullifier — public in every login — could ban
 * that user, (b) a ban on one site applied wherever the same value appeared, and (c) a restart
 * lifted every ban.
 *
 * Now:
 *   - lists are keyed by domainHash = PoseidonHash.domainHash(canonical domain); a verifier
 *     asks about its OWN domain only;
 *   - writes must be signed by the Ed25519 key configured for that domain
 *     (REGISTRY_VERIFIERS = [{ "domain": "bank.example", "publicKey": "<base64 32 bytes>" }]);
 *     unknown domain → 403, bad/old/replayed signature → 401 (wallet-sdk registry-auth);
 *   - every accepted write is appended (fsync) to a ChainedLog: {domainHash, nullifier, the
 *     signed request, keyId}; at boot the chain is verified and replayed, and a broken chain or
 *     a malformed record refuses to start.
 *
 * Until 2026-12-23 each domain's list was an indexed Merkle tree and the login circuit proved
 * non-membership against its root. Nf is public in every login, so the verifier now just looks
 * it up (POST /nullifiers/check).
 */
import { createHash, KeyObject } from 'crypto';
import {
  AppendLog, Chained, ChainedLog, MemoryLog, StorageError,
  PoseidonHash, canonicalizeDomain, canonicalNullifier,
  registryPublicKey, verifyRegistryWrite, RegistryAuthError, REGISTRY_WRITE_WINDOW_MS,
} from 'wallet-sdk';

export interface VerifierKeyConfig {
  domain: string;
  /** base64 of the raw 32-byte Ed25519 public key */
  publicKey: string;
}

export interface RegistryEntry {
  at: number;
  domain: string;
  domainHash: string;
  nullifier: string;
  keyId: string;
  ts: number;
  nonce: string;
  reason: string;
  signature: string;
}

export class RegistryForbiddenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegistryForbiddenError';
  }
}
export class RegistryConflictError extends Error {
  constructor() {
    super('Nullifier already registered for this domain');
    this.name = 'RegistryConflictError';
  }
}
export { RegistryAuthError };

const HEX64 = /^[0-9a-f]{64}$/;
/** domainHash as the registry spells it: 64 lowercase hex. */
export async function domainHashHex(domain: string): Promise<string> {
  return (await PoseidonHash.domainHashAsync(domain)).toString(16).padStart(64, '0');
}
export function parseDomainHash(x: unknown): string {
  if (typeof x !== 'string' || !HEX64.test(x)) throw new RegistryForbiddenError('domainHash must be 64 lowercase hex');
  return x;
}

/** Parse REGISTRY_VERIFIERS (JSON array). Throws on anything malformed. */
export function parseVerifierConfig(raw: string | undefined): VerifierKeyConfig[] {
  if (!raw || raw.trim() === '') return [];
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    throw new Error('REGISTRY_VERIFIERS must be JSON: [{"domain":"bank.example","publicKey":"<base64>"}]');
  }
  if (!Array.isArray(v)) throw new Error('REGISTRY_VERIFIERS must be a JSON array');
  return v.map((e, i) => {
    if (!e || typeof e.domain !== 'string' || typeof e.publicKey !== 'string') {
      throw new Error(`REGISTRY_VERIFIERS[${i}] needs "domain" and "publicKey"`);
    }
    registryPublicKey(e.publicKey); // validates
    return { domain: canonicalizeDomain(e.domain), publicKey: e.publicKey };
  });
}

export class DomainRegistry {
  /** domainHash → banned nullifiers (canonical 64-hex) */
  private readonly bans = new Map<string, Set<string>>();
  private readonly keys = new Map<string, { key: KeyObject; domain: string; keyId: string }>();
  private readonly recentNonces = new Map<string, number>();
  private readonly log: ChainedLog<RegistryEntry>;
  private writeQueue: Promise<unknown> = Promise.resolve();

  private constructor(log: AppendLog<Chained<RegistryEntry>>) {
    this.log = new ChainedLog<RegistryEntry>(log);
  }

  /**
   * Load keys, verify and replay the audit log. Throws (refuse to start) on a broken chain, a
   * malformed record, or a log written by the tree design.
   */
  static async open(opts: { log?: AppendLog<Chained<RegistryEntry>>; verifiers: VerifierKeyConfig[] }): Promise<DomainRegistry> {
    const reg = new DomainRegistry(opts.log ?? new MemoryLog<Chained<RegistryEntry>>());
    for (const v of opts.verifiers) {
      const dh = await domainHashHex(v.domain);
      if (reg.keys.has(dh)) throw new Error(`REGISTRY_VERIFIERS lists ${v.domain} twice`);
      const keyId = createHash('sha256').update(Buffer.from(v.publicKey, 'base64')).digest('hex').slice(0, 16);
      reg.keys.set(dh, { key: registryPublicKey(v.publicKey), domain: v.domain, keyId });
    }
    for (const e of reg.log.load()) {
      // A record with a `root` was written by the tree design. Its nullifiers are the old 252-bit
      // values, which the current circuit never produces: replaying it would lift every ban
      // without a word.
      if ('root' in e) {
        throw new StorageError(
          `${reg.log.location}: record ${e.seq} was written before 2026-12-23 (ban tree). Its bans cannot ` +
            'apply to current nullifiers; move the log aside, start a fresh registry and ban again.',
        );
      }
      let canonical: string | undefined;
      try { canonical = canonicalNullifier(e.nullifier); } catch { /* reported below */ }
      if (canonical === undefined || canonical !== e.nullifier) {
        throw new StorageError(`${reg.log.location}: record ${e.seq} holds a nullifier that is not canonical`);
      }
      reg.add(e.domainHash, canonical);
    }
    return reg;
  }

  get location(): string {
    return this.log.location;
  }

  /** True iff the value is banned in this domain, however it is spelled. Throws on a non-nullifier. */
  has(domainHash: string, nullifier: string): boolean {
    const dh = parseDomainHash(domainHash);
    return this.bans.get(dh)?.has(canonicalNullifier(nullifier)) ?? false;
  }

  private add(dh: string, nullifier: string): void {
    let set = this.bans.get(dh);
    if (!set) this.bans.set(dh, (set = new Set()));
    set.add(nullifier);
  }

  /**
   * An authenticated write. Throws RegistryForbiddenError (403: no key for this domain),
   * RegistryAuthError (401: bad shape / signature / timestamp / replayed nonce),
   * InvalidNullifierError (400), RegistryConflictError (409: already banned).
   * Writes are serialized, and each one is on disk (fsync) before this resolves.
   */
  register(body: unknown, now: number = Date.now()): Promise<Chained<RegistryEntry>> {
    const run = this.writeQueue.then(() => this.registerNow(body, now));
    this.writeQueue = run.catch(() => undefined);
    return run;
  }

  private async registerNow(body: unknown, now: number): Promise<Chained<RegistryEntry>> {
    const dh = (body as { domainHash?: unknown })?.domainHash;
    if (typeof dh !== 'string' || !HEX64.test(dh)) throw new RegistryAuthError('domainHash must be 64 lowercase hex');
    const k = this.keys.get(dh);
    if (!k) throw new RegistryForbiddenError('no verifier key is registered for this domain');
    const w = verifyRegistryWrite(k.key, body, now);
    for (const [n, t] of this.recentNonces) if (now - t > 2 * REGISTRY_WRITE_WINDOW_MS) this.recentNonces.delete(n);
    const nonceKey = `${dh}:${w.nonce}`;
    if (this.recentNonces.has(nonceKey)) throw new RegistryAuthError('replayed request (nonce already used)');
    this.recentNonces.set(nonceKey, now);
    const nullifier = canonicalNullifier(w.nullifier);
    if (this.bans.get(dh)?.has(nullifier)) throw new RegistryConflictError();
    const entry = this.log.append({
      at: now, domain: k.domain, domainHash: dh, nullifier, keyId: k.keyId,
      ts: w.ts, nonce: w.nonce, reason: w.reason, signature: w.signature,
    });
    this.add(dh, nullifier); // only once it is on disk
    return entry;
  }

  stats(): { domains: number; nullifiers: number; registeredVerifiers: string[] } {
    let n = 0;
    for (const set of this.bans.values()) n += set.size;
    return { domains: this.bans.size, nullifiers: n, registeredVerifiers: [...this.keys.values()].map((k) => k.domain) };
  }
}

// ── process-wide instance (app.ts opens it; tests may open their own) ─────────
let current: DomainRegistry | undefined;
export function setRegistry(r: DomainRegistry): void {
  current = r;
}
export function getRegistry(): DomainRegistry {
  if (!current) throw new Error('registry not opened (app.ts must call DomainRegistry.open first)');
  return current;
}
