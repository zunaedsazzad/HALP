/**
 * The wallet's credential store over an append-only log (G-4): put/delete events, replayed at
 * startup, so a restart keeps the holder's credentials. app.ts opens it with openLog
 * ('credentials': <HALP_DATA_DIR>/credentials.jsonl, mode 0600; memory only with
 * NODE_ENV=development). The master secret is NOT here — it stays in the OS keychain (G-3).
 */
import { AppendLog, MemoryLog } from 'wallet-sdk';

type Event<T> = { op: 'put'; credential: T & { id: string } } | { op: 'del'; id: string };

export class CredentialStore<T extends { id: string }> {
  private map = new Map<string, T>();
  private log: AppendLog<Event<T>> = new MemoryLog<Event<T>>();

  /** Replace the backing log and replay it. */
  open(log: AppendLog<Event<T>>): this {
    this.log = log;
    this.map.clear();
    for (const e of log.load()) {
      if (e.op === 'put') this.map.set(e.credential.id, e.credential);
      else this.map.delete(e.id);
    }
    return this;
  }

  get size(): number { return this.map.size; }
  get(id: string): T | undefined { return this.map.get(id); }
  has(id: string): boolean { return this.map.has(id); }
  values(): IterableIterator<T> { return this.map.values(); }
  set(id: string, credential: T): this {
    this.log.append({ op: 'put', credential: { ...credential, id } });
    this.map.set(id, credential);
    return this;
  }
  delete(id: string): boolean {
    if (!this.map.has(id)) return false;
    this.log.append({ op: 'del', id });
    return this.map.delete(id);
  }
}
