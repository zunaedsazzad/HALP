/**
 * The verifier's persistent state (G-4): one append-only JSONL log per kind of state, from
 * wallet-sdk's openLog (HALP_DATA_DIR, or memory with NODE_ENV=development, or refuse).
 *
 *   challenges   issued / consumed events → outstanding challenges survive a restart, and a
 *                consumed challenge stays consumed
 *   nonces       used sessionNonces (within their TTL)
 *   sessions     pseudonym → nullifier records (for revoke-by-pseudonym and IDS bans)
 *   revocations  the revocation audit log
 *   daily-bans-<day>  one file per UTC day with that day's bans (daily IDs only; daily-bans.ts).
 *                Pruning a day deletes its file, so a crash can never damage another day's bans
 *
 * app.ts calls configureStores() before anything runs. Components used without it (tests,
 * scripts) get an in-memory log, i.e. today's behaviour.
 */
import * as fs from 'fs';
import * as path from 'path';
import { AppendLog, JsonlLog, MemoryLog, openLog } from 'wallet-sdk';

export type StoreName = 'challenges' | 'nonces' | 'sessions' | 'revocations';
const NAMES: StoreName[] = ['challenges', 'nonces', 'sessions', 'revocations'];
const logs = new Map<StoreName, AppendLog<any>>();

let dataDir: string | undefined;

/** Open every log (throws without HALP_DATA_DIR outside development: the service must not start). */
export function configureStores(env: NodeJS.ProcessEnv = process.env): void {
  for (const n of NAMES) logs.set(n, openLog(n, env));
  dataDir = env.HALP_DATA_DIR || undefined;
}

export function storeLog<T>(name: StoreName): AppendLog<T> {
  let l = logs.get(name);
  if (!l) {
    l = new MemoryLog<T>();
    logs.set(name, l);
  }
  return l as AppendLog<T>;
}

/** Logs named <prefix>-<day>, one per UTC day, that can be listed and deleted. */
export interface DayLogs<T> {
  readonly location: string;
  days(): number[];
  open(day: number): AppendLog<T>;
  remove(day: number): void;
}

export class MemoryDayLogs<T> implements DayLogs<T> {
  readonly location = 'memory';
  private readonly logs = new Map<number, AppendLog<T>>();
  days(): number[] { return [...this.logs.keys()]; }
  open(day: number): AppendLog<T> {
    let l = this.logs.get(day);
    if (!l) this.logs.set(day, (l = new MemoryLog<T>()));
    return l;
  }
  remove(day: number): void { this.logs.delete(day); }
}

export class FileDayLogs<T> implements DayLogs<T> {
  readonly location: string;
  private readonly logs = new Map<number, JsonlLog<T>>();
  constructor(dir: string, private readonly prefix: string) {
    this.location = path.resolve(dir);
  }
  private file(day: number): string { return path.join(this.location, `${this.prefix}-${day}.jsonl`); }
  days(): number[] {
    if (!fs.existsSync(this.location)) return [];
    const name = new RegExp(`^${this.prefix}-(0|[1-9][0-9]*)\\.jsonl$`);
    return fs.readdirSync(this.location).flatMap((f) => { const m = name.exec(f); return m ? [Number(m[1])] : []; });
  }
  open(day: number): AppendLog<T> {
    let l = this.logs.get(day);
    if (!l) this.logs.set(day, (l = new JsonlLog<T>(this.file(day))));
    return l;
  }
  remove(day: number): void {
    this.logs.get(day)?.close();
    this.logs.delete(day);
    fs.rmSync(this.file(day), { force: true });
  }
}

/** Day logs in the configured HALP_DATA_DIR; in memory without configureStores() or in development, like storeLog. */
export function dayLogs<T>(prefix: string): DayLogs<T> {
  return dataDir ? new FileDayLogs<T>(dataDir, prefix) : new MemoryDayLogs<T>();
}

/** Tests only: forget configured logs so a "restarted" component re-reads them. */
export function _resetStoresForTests(): void {
  logs.clear();
  dataDir = undefined;
}
