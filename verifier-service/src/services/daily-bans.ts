/**
 * Bans on daily IDs (docs/daily-ids.md): the verifier's own store.
 *
 * A daily ID is Nf_day = Poseidon(ms, contextHash(domain, day)). It exists for one UTC day, so a ban
 * on it does too: the next day the same holder has another ID, and this verifier cannot tell. These
 * bans never go to the registry. Permanent bans stay there, unchanged.
 *
 *   - One file per day in HALP_DATA_DIR: daily-bans-<day>.jsonl (fsync per record, 0600), read back
 *     at start, so a restart lifts no ban. A damaged file stops the service (fail closed).
 *   - A day's file is deleted once no login for that day can still be in progress: a challenge made at
 *     23:59:59 may be answered until 00:04:59 with the old day's ID, so a day is kept for
 *     PRUNE_AFTER_MS (two challenge lifetimes) after it ends.
 *   - A lookup for a day that may already be pruned gives no answer (the login is refused with 503),
 *     never "not banned".
 */
import { StorageError, canonicalNullifier, dayEndMs, isDay, PoseidonHash, utcDay } from 'wallet-sdk';
import { CHALLENGE_TTL_MS } from './challenge-manager';
import { DayLogs, MemoryDayLogs, dayLogs } from './stores';

export interface DailyBan {
  day: number;
  /** 64 lowercase hex: contextHash(domain, day) */
  contextHash: string;
  /** 64 lowercase hex: Nf_day */
  nullifier: string;
  at: number;
  reason: string;
}

/** A day is kept this long after it ends: longer than any challenge made on it can live. */
export const PRUNE_AFTER_MS = 2 * CHALLENGE_TTL_MS;

export class DayEndedError extends Error {
  constructor(readonly day: number) {
    super(`day ${day} ended at ${new Date(dayEndMs(day)).toISOString()}: its daily IDs are no longer accepted, so there is nothing to ban`);
    this.name = 'DayEndedError';
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
/** contextHash as the lists are keyed: 64 lowercase hex. */
export const contextHashHex = (domain: string, day: number): string =>
  PoseidonHash.contextHash(domain, day).toString(16).padStart(64, '0');

export class DailyBanStore {
  /** day → contextHash → banned nullifiers */
  private readonly bans = new Map<number, Map<string, Set<string>>>();

  constructor(private readonly logs: DayLogs<DailyBan> = new MemoryDayLogs<DailyBan>(), private readonly clock: () => number = () => Date.now()) {
    this.prune();
    for (const day of logs.days()) {
      logs.open(day).load().forEach((r, i) => {
        let nf: string | undefined;
        try { nf = canonicalNullifier(r?.nullifier); } catch { /* reported below */ }
        if (!r || r.day !== day || nf === undefined || nf !== r.nullifier || typeof r.contextHash !== 'string' || !HEX64.test(r.contextHash)) {
          throw new StorageError(`${logs.location}: record ${i + 1} of the daily bans for day ${day} is malformed (refusing to start)`);
        }
        this.add(day, r.contextHash, nf);
      });
    }
  }

  /** True while logins for this day can still be accepted, plus a margin. */
  private kept(day: number): boolean {
    return this.clock() < dayEndMs(day) + PRUNE_AFTER_MS;
  }

  private add(day: number, contextHash: string, nullifier: string): void {
    let d = this.bans.get(day);
    if (!d) this.bans.set(day, (d = new Map()));
    let set = d.get(contextHash);
    if (!set) d.set(contextHash, (set = new Set()));
    set.add(nullifier);
  }

  /** Ban a daily ID for the rest of its day. On disk before this returns. Banning twice is a no-op. */
  ban(domain: string, day: number, nullifier: string, reason = ''): { contextHash: string; nullifier: string; endsAt: number } {
    this.prune();
    if (!isDay(day) || day > utcDay(this.clock()) + 1) throw new Error('daily ban: not a day this verifier can have seen');
    if (!this.kept(day)) throw new DayEndedError(day);
    const nf = canonicalNullifier(nullifier);
    const contextHash = contextHashHex(domain, day);
    if (!this.bans.get(day)?.get(contextHash)?.has(nf)) {
      this.logs.open(day).append({ day, contextHash, nullifier: nf, at: this.clock(), reason: reason.slice(0, 200) });
      this.add(day, contextHash, nf);
    }
    return { contextHash, nullifier: nf, endsAt: dayEndMs(day) };
  }

  /** Is this daily ID banned? No answer (`error`) once the day's list may be gone. */
  check(day: number, contextHash: string, nullifier: string): { banned: boolean; error?: undefined } | { banned?: undefined; error: string } {
    if (!isDay(day) || !this.kept(day)) return { error: 'the ban list of that day is gone' };
    if (!HEX64.test(contextHash)) return { error: 'contextHash must be 64 lowercase hex' };
    return { banned: this.bans.get(day)?.get(contextHash)?.has(canonicalNullifier(nullifier)) ?? false };
  }

  /** Delete every day whose IDs can no longer be used. Runs at start, at every ban and every minute. */
  prune(): number[] {
    const gone = [...new Set([...this.logs.days(), ...this.bans.keys()])].filter((d) => !this.kept(d));
    for (const d of gone) {
      this.bans.delete(d);
      // A file that cannot be deleted must not stop a ban or the service; the next prune tries again.
      try { this.logs.remove(d); } catch (e) { console.error(`[DailyBans] could not delete day ${d}: ${(e as Error).message}`); }
    }
    return gone;
  }

  /** Days that have at least one ban (tests, admin). */
  days(): number[] {
    return [...this.bans.keys()].sort((a, b) => a - b);
  }
}

let shared: DailyBanStore | undefined;
/** One store per process (app.ts opens it at start when VERIFIER_ID_SCOPE=daily). */
export function dailyBans(): DailyBanStore {
  if (!shared) {
    const store = new DailyBanStore(dayLogs<DailyBan>('daily-bans'));
    setInterval(() => store.prune(), 60 * 1000).unref(); // never keeps the process alive on its own
    shared = store;
  }
  return shared;
}

/** Tests only: the next dailyBans() reads the files again, like a restarted service. */
export function _resetDailyBansForTests(): void {
  shared = undefined;
}
