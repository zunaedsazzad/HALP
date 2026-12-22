/**
 * The revocation registry: one indexed Merkle tree per domainHash, authenticated writes,
 * an append-only hash-chained audit log, and restart persistence (G-1b, G-4).
 *
 * Before: ONE global tree that anyone could write to (POST /nullifiers/register had no auth),
 * in memory only, so (a) anyone who saw a nullifier — public in every login — could ban that
 * user, (b) a ban on one site applied wherever the same 252-bit value appeared, and (c) a
 * restart lifted every ban.
 *
 * Now:
 *   - trees are keyed by domainHash = PoseidonHash.domainHash(canonical domain); a verifier
 *     reads and proves against its OWN domain's root (registryRoot is already a public SNARK
 *     input, so no circuit change);
 *   - writes must be signed by the Ed25519 key configured for that domain
 *     (REGISTRY_VERIFIERS = [{ "domain": "bank.example", "publicKey": "<base64 32 bytes>" }]);
 *     unknown domain → 403, bad/old/replayed signature → 401 (wallet-sdk registry-auth);
 *   - every accepted write is appended (fsync) to a ChainedLog: {domainHash, nullifier, root
 *     after insert, the signed request, keyId}; at boot the log is verified and replayed and
 *     every recorded root is recomputed — any mismatch refuses to start.
 */
import { createHash, KeyObject } from 'crypto';
import {
  AppendLog, Chained, ChainedLog, MemoryLog, StorageError,
  PoseidonHash, canonicalizeDomain,
  registryPublicKey, verifyRegistryWrite, RegistryAuthError, REGISTRY_WRITE_WINDOW_MS,
} from 'wallet-sdk';
import { IndexedMerkleTree, canonicalNullifier, MerkleProof } from './indexed-merkle-tree';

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
  root: string;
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

let emptyRoot: string | undefined;

export class DomainRegistry {
  private readonly trees = new Map<string, IndexedMerkleTree>();
  private readonly keys = new Map<string, { key: KeyObject; domain: string; keyId: string }>();
  private readonly recentNonces = new Map<string, number>();
  private readonly log: ChainedLog<RegistryEntry>;
  private writeQueue: Promise<unknown> = Promise.resolve();

  private constructor(log: AppendLog<Chained<RegistryEntry>>) {
    this.log = new ChainedLog<RegistryEntry>(log);
  }

  /**
   * Load keys, verify and replay the audit log, rebuild every domain's tree and check each
   * recorded root. Throws (refuse to start) on a broken chain or a root mismatch.
   */
  static async open(opts: { log?: AppendLog<Chained<RegistryEntry>>; verifiers: VerifierKeyConfig[] }): Promise<DomainRegistry> {
    const reg = new DomainRegistry(opts.log ?? new MemoryLog<Chained<RegistryEntry>>());
    const probe = new IndexedMerkleTree(20);
    await quiet(() => probe.initialize());
    emptyRoot = probe.getRoot();
    for (const v of opts.verifiers) {
      const dh = await domainHashHex(v.domain);
      if (reg.keys.has(dh)) throw new Error(`REGISTRY_VERIFIERS lists ${v.domain} twice`);
      const keyId = createHash('sha256').update(Buffer.from(v.publicKey, 'base64')).digest('hex').slice(0, 16);
      reg.keys.set(dh, { key: registryPublicKey(v.publicKey), domain: v.domain, keyId });
    }
    const entries = reg.log.load();
    for (const e of entries) {
      const t = await reg.tree(e.domainHash, true);
      await quiet(() => t.addLeaf(e.nullifier));
      if (t.getRoot() !== e.root) {
        // A log written before the 2026-12 port hashed with BN254 Poseidon, and one written before
        // G-14 (2026-12-23) hashed empty slots as Poseidon3(0,0,0): every record fails here. The
        // first kind cannot be recomputed on BLS12-381 without the holders' secrets
        // (docs/leg-b-curve-migration.md §4.3), so neither is replayed silently.
        throw new StorageError(
          `${reg.log.location}: record ${e.seq} says root ${e.root.slice(0, 12)}… but the replay gives ${t.getRoot().slice(0, 12)}…` +
            (e.seq <= 1
              ? ' (a log from before the BLS12-381 port or before the G-14 empty-node change cannot be replayed; move it aside and start a fresh registry)'
              : ''),
        );
      }
    }
    return reg;
  }

  get location(): string {
    return this.log.location;
  }

  private async tree(dh: string, create: boolean): Promise<IndexedMerkleTree> {
    let t = this.trees.get(dh);
    if (!t) {
      t = new IndexedMerkleTree(20);
      await quiet(() => t!.initialize());
      if (create) this.trees.set(dh, t);
    }
    return t;
  }

  /** The current root of a domain's tree (the empty-tree root for a domain with no bans). */
  root(domainHash: string): string {
    const dh = parseDomainHash(domainHash);
    return this.trees.get(dh)?.getRoot() ?? emptyRoot!;
  }

  has(domainHash: string, nullifier: string): boolean {
    const dh = parseDomainHash(domainHash);
    return this.trees.get(dh)?.hasNullifier(nullifier) ?? false;
  }

  async nonMembershipProof(domainHash: string, nullifier: string): Promise<MerkleProof> {
    const t = await this.tree(parseDomainHash(domainHash), false);
    return quiet(() => t.getNonMembershipProof(nullifier));
  }

  async membershipProof(domainHash: string, nullifier: string): Promise<MerkleProof | null> {
    const t = this.trees.get(parseDomainHash(domainHash));
    return t ? quiet(() => t.getMembershipProof(nullifier)) : null;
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
    const t = await this.tree(dh, true);
    if (t.hasNullifier(nullifier)) throw new RegistryConflictError();
    await quiet(() => t.addLeaf(nullifier));
    return this.log.append({
      at: now, domain: k.domain, domainHash: dh, nullifier, root: t.getRoot(), keyId: k.keyId,
      ts: w.ts, nonce: w.nonce, reason: w.reason, signature: w.signature,
    });
  }

  stats(): { domains: number; nullifiers: number; registeredVerifiers: string[] } {
    let n = 0;
    for (const t of this.trees.values()) n += t.getStats().leafCount - 1;
    return { domains: this.trees.size, nullifiers: n, registeredVerifiers: [...this.keys.values()].map((k) => k.domain) };
  }
}

async function quiet<T>(fn: () => Promise<T> | T): Promise<T> {
  const l = console.log;
  console.log = () => {};
  try {
    return await fn();
  } finally {
    console.log = l;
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
