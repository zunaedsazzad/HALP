/**
 * The verifier's persistent state (G-4): one append-only JSONL log per kind of state, from
 * wallet-sdk's openLog (HALP_DATA_DIR, or memory with NODE_ENV=development, or refuse).
 *
 *   challenges   issued / consumed events → outstanding challenges survive a restart, and a
 *                consumed challenge stays consumed
 *   nonces       used sessionNonces (within their TTL)
 *   sessions     pseudonym → nullifier records (for revoke-by-pseudonym and IDS bans)
 *   revocations  the revocation audit log
 *
 * app.ts calls configureStores() before anything runs. Components used without it (tests,
 * scripts) get an in-memory log, i.e. today's behaviour.
 */
import { AppendLog, MemoryLog, openLog } from 'wallet-sdk';

export type StoreName = 'challenges' | 'nonces' | 'sessions' | 'revocations';
const NAMES: StoreName[] = ['challenges', 'nonces', 'sessions', 'revocations'];
const logs = new Map<StoreName, AppendLog<any>>();

/** Open every log (throws without HALP_DATA_DIR outside development: the service must not start). */
export function configureStores(env: NodeJS.ProcessEnv = process.env): void {
  for (const n of NAMES) logs.set(n, openLog(n, env));
}

export function storeLog<T>(name: StoreName): AppendLog<T> {
  let l = logs.get(name);
  if (!l) {
    l = new MemoryLog<T>();
    logs.set(name, l);
  }
  return l as AppendLog<T>;
}

/** Tests only: forget configured logs so a "restarted" component re-reads them. */
export function _resetStoresForTests(): void {
  logs.clear();
}
