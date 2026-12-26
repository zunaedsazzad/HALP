/**
 * storage.ts — the one persistence primitive for HALP services (G-4).
 *
 * An append-only log of JSON records, one per line (JSONL). Every service rebuilds its state by
 * replaying its logs at startup, so a restart keeps bans, challenges, used nonces, sessions,
 * credentials and the issuance policy. No database and no new dependency (the decision in
 * docs/defect-remediation-plan.md, Q2).
 *
 *   - append() writes one line and fsyncs before returning: a record the caller acted on is on disk.
 *   - load() refuses a corrupt file (fail closed). The only tolerated damage is a torn LAST line
 *     (a crash in the middle of a write): it is cut off, with a warning, before new appends.
 *   - ChainedLog adds a SHA-256 hash chain (each record carries prev + hash), so deleting or
 *     editing an earlier record is detected at load. Used for the registry's audit log.
 *   - openLog(name) picks the backend: HALP_DATA_DIR → <dir>/<name>.jsonl; otherwise memory only
 *     with NODE_ENV=development (loud warning); otherwise it throws — a production service must
 *     not silently forget its state.
 */
import * as fs from 'fs';
import * as path from 'path';
import { createHash } from 'crypto';

export class StorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StorageError';
  }
}

export interface AppendLog<T> {
  /** where the records live, for messages ("memory" for MemoryLog) */
  readonly location: string;
  load(): T[];
  append(record: T): void;
}

export class MemoryLog<T> implements AppendLog<T> {
  readonly location = 'memory';
  private readonly records: T[] = [];
  load(): T[] {
    return this.records.map((r) => JSON.parse(JSON.stringify(r)));
  }
  append(record: T): void {
    this.records.push(JSON.parse(JSON.stringify(record)));
  }
}

export class JsonlLog<T> implements AppendLog<T> {
  private fd: number | null = null;
  constructor(readonly location: string) {
    fs.mkdirSync(path.dirname(location), { recursive: true });
  }

  load(): T[] {
    if (!fs.existsSync(this.location)) return [];
    const text = fs.readFileSync(this.location, 'utf8');
    if (text.length === 0) return [];
    const lines = text.split('\n');
    const last = lines.pop()!; // '' when the file ends with a newline
    const out: T[] = [];
    for (let i = 0; i < lines.length; i++) {
      try {
        out.push(JSON.parse(lines[i]) as T);
      } catch {
        throw new StorageError(`${this.location}: line ${i + 1} is not valid JSON (refusing to start on a corrupt log)`);
      }
    }
    if (last !== '') {
      // A torn final write. Drop it so the next append starts on a fresh line.
      console.warn(`[storage] ${this.location}: discarding a torn final record (${last.length} bytes) from an interrupted write`);
      fs.truncateSync(this.location, Buffer.byteLength(text, 'utf8') - Buffer.byteLength(last, 'utf8'));
    }
    return out;
  }

  append(record: T): void {
    if (this.fd === null) this.fd = fs.openSync(this.location, 'a', 0o600);
    fs.writeSync(this.fd, JSON.stringify(record) + '\n');
    fs.fsyncSync(this.fd);
  }

  /** Release the file (the next append opens it again). For logs that are deleted, such as an ended day's bans. */
  close(): void {
    if (this.fd !== null) fs.closeSync(this.fd);
    this.fd = null;
  }
}

/** Canonical JSON (sorted keys) for hashing. */
function canonical(x: unknown): string {
  if (Array.isArray(x)) return `[${x.map(canonical).join(',')}]`;
  if (x && typeof x === 'object') {
    return `{${Object.keys(x as object).sort().map((k) => `${JSON.stringify(k)}:${canonical((x as any)[k])}`).join(',')}}`;
  }
  return JSON.stringify(x);
}

export type Chained<T> = T & { seq: number; prev: string; hash: string };
const GENESIS = '0'.repeat(64);

/**
 * A hash-chained log: record n carries prev = hash(n−1) and hash = SHA256(prev ‖ canonical(record)).
 * load() verifies the whole chain; any edit, reorder or deletion before the tail is detected.
 * (Truncating the tail is not detectable from the log alone; the registry also checks each
 * domain's root against the root recorded in its last entry.)
 */
export class ChainedLog<T extends object> {
  private head = GENESIS;
  private seq = 0;
  constructor(private readonly inner: AppendLog<Chained<T>>) {}
  get location(): string {
    return this.inner.location;
  }

  load(): Chained<T>[] {
    const recs = this.inner.load();
    let prev = GENESIS;
    recs.forEach((r, i) => {
      const { seq, prev: p, hash, ...body } = r as Chained<T>;
      if (seq !== i + 1 || p !== prev) throw new StorageError(`${this.location}: hash chain broken at record ${i + 1}`);
      const h = createHash('sha256').update(prev + canonical(body)).digest('hex');
      if (h !== hash) throw new StorageError(`${this.location}: record ${i + 1} was modified`);
      prev = hash;
    });
    this.head = prev;
    this.seq = recs.length;
    return recs;
  }

  append(record: T): Chained<T> {
    const seq = this.seq + 1;
    const hash = createHash('sha256').update(this.head + canonical(record)).digest('hex');
    const full = { ...record, seq, prev: this.head, hash } as Chained<T>;
    this.inner.append(full);
    this.head = hash;
    this.seq = seq;
    return full;
  }
}

const warned = new Set<string>();

/**
 * The log called `name` for this process: <HALP_DATA_DIR>/<name>.jsonl, or memory only with
 * NODE_ENV=development (warned once per name), or a StorageError.
 */
export function openLog<T>(name: string, env: NodeJS.ProcessEnv = process.env): AppendLog<T> {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(name)) throw new StorageError(`bad log name ${JSON.stringify(name)}`);
  const dir = env.HALP_DATA_DIR;
  if (dir) return new JsonlLog<T>(path.resolve(dir, `${name}.jsonl`));
  if (env.NODE_ENV === 'development') {
    if (!warned.has(name)) {
      warned.add(name);
      console.warn(`!! [storage] HALP_DATA_DIR is not set: "${name}" is kept IN MEMORY ONLY (NODE_ENV=development). A restart loses it.`);
    }
    return new MemoryLog<T>();
  }
  throw new StorageError(
    `HALP_DATA_DIR is required (state "${name}" must survive restarts), or set NODE_ENV=development for in-memory testing.`,
  );
}
