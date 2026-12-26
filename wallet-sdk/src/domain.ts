/**
 * domain.ts — the ONE definition of a HALP login domain (G-12).
 *
 * The login domain feeds domainHash = Poseidon(chunks(domain)), and through it the
 * per-domain nullifier. Two rules keep it sound:
 *
 *   1. It is canonical. Every party (wallet, verifier, PoseidonHash.domainHash) passes it
 *      through canonicalizeDomain, so "BANK.example", "bank.example." and
 *      "https://bank.example:443/login" are the same domain and give the same nullifier.
 *      Otherwise a banned user requests a variant and gets a fresh nullifier.
 *
 *   2. It is not chosen by whoever asks. The WALLET derives it from the verifier's
 *      authenticated origin (domainFromOrigin), and refuses to prove when a challenge names
 *      a different domain (loginDomain). The VERIFIER uses its configured VERIFIER_DOMAIN and
 *      never a client-supplied one. Otherwise a malicious relying party names another site's
 *      domain and receives that site's nullifier.
 *
 * A domain is the exact host: scheme, port, path and credentials are not part of it, so
 * login.bank.example and bank.example are different domains, and two services on one host
 * share one domain.
 *
 * Canonical form:
 *   - WHATWG URL host parsing: lowercase, IDNA → punycode (UTS #46, which also folds
 *     full-width characters), IPv4 normalized to dotted decimal, IPv6 kept in brackets;
 *   - one trailing dot removed ("bank.example." → "bank.example");
 *   - DNS names: labels of 1–63 characters from [a-z0-9-], not starting or ending with "-";
 *     at most 253 characters in total.
 */

export class DomainError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DomainError';
  }
}

/** The wallet was asked to prove for a domain other than the verifier it is talking to. */
export class DomainMismatchError extends DomainError {
  constructor(readonly verifierDomain: string, readonly challengeDomain: string) {
    super(
      `refusing to prove: the verifier at "${verifierDomain}" issued a challenge for ` +
        `"${challengeDomain}". A relying party may only request proofs for its own domain.`,
    );
    this.name = 'DomainMismatchError';
  }
}

const MAX_DOMAIN = 253;
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/**
 * Canonical login domain from a bare host ("Bank.Example", "bank.example:8443",
 * "bücher.example", "[::1]") or an http(s) URL / origin ("https://bank.example/login").
 * Throws DomainError on anything else.
 */
export function canonicalizeDomain(input: string): string {
  if (typeof input !== 'string' || input.length === 0) throw new DomainError('domain: empty');
  if (/\s/.test(input)) throw new DomainError(`domain: contains whitespace: ${JSON.stringify(input)}`);

  let url: URL;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) {
    try {
      url = new URL(input);
    } catch {
      throw new DomainError(`domain: not a valid URL: ${JSON.stringify(input)}`);
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw new DomainError(`domain: only http(s) URLs carry a login domain, got ${url.protocol}`);
    }
  } else {
    // A bare host, optionally with a port. Anything URL-like beyond that is ambiguous.
    if (/[/?#@\\]/.test(input)) {
      throw new DomainError(`domain: a bare host may not contain / ? # @ or \\: ${JSON.stringify(input)}`);
    }
    try {
      url = new URL(`https://${input}`);
    } catch {
      throw new DomainError(`domain: not a valid host: ${JSON.stringify(input)}`);
    }
  }
  if (url.username || url.password) throw new DomainError('domain: URL credentials are not allowed');

  let host = url.hostname;
  if (host.startsWith('[')) return host; // IPv6 literal, already normalized by the URL parser
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host.length === 0) throw new DomainError('domain: empty host');

  const v4 = IPV4.exec(host);
  if (v4) {
    if (v4.slice(1).some((o) => Number(o) > 255)) throw new DomainError(`domain: bad IPv4 address ${host}`);
    return host;
  }
  if (host.length > MAX_DOMAIN) throw new DomainError(`domain: longer than ${MAX_DOMAIN} characters`);
  for (const label of host.split('.')) {
    if (!LABEL.test(label)) {
      throw new DomainError(
        `domain: invalid label ${JSON.stringify(label)} in ${JSON.stringify(host)} ` +
          '(1–63 characters of a-z, 0-9 and "-", not starting or ending with "-")',
      );
    }
  }
  return host;
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * The login domain of the verifier the wallet is connected to, from its URL. The scheme
 * must be https, so the host is authenticated by TLS. Plain http is accepted only for
 * loopback hosts (local development).
 */
export function domainFromOrigin(verifierUrl: string): string {
  let url: URL;
  try {
    url = new URL(verifierUrl);
  } catch {
    throw new DomainError(`verifier URL is not a valid URL: ${JSON.stringify(verifierUrl)}`);
  }
  const domain = canonicalizeDomain(verifierUrl);
  if (url.protocol === 'https:') return domain;
  if (url.protocol === 'http:' && LOOPBACK.has(domain)) return domain;
  throw new DomainError(
    `verifier URL must use https (the domain must come from an authenticated origin); ` +
      `plain http is only allowed for localhost, got ${JSON.stringify(verifierUrl)}`,
  );
}

/**
 * The domain the wallet proves for: the verifier's origin, ALWAYS. A domain named in the
 * challenge response is only cross-checked. If it differs (after canonicalization), or is
 * not a valid domain, throw DomainMismatchError instead of proving.
 */
export function loginDomain(verifierUrl: string, challenge?: { domain?: unknown }): string {
  const own = domainFromOrigin(verifierUrl);
  const named = challenge?.domain;
  if (named === undefined || named === null) return own;
  let canonical: string;
  try {
    canonical = canonicalizeDomain(String(named));
  } catch {
    throw new DomainMismatchError(own, String(named));
  }
  if (canonical !== own) throw new DomainMismatchError(own, String(named));
  return own;
}

// ── ID types: permanent and daily (docs/daily-ids.md) ─────────────────────────

/**
 * Which ID a website gets.
 *   permanent  Nf     = Poseidon(ms, domainHash)                the same at every login (accounts)
 *   daily      Nf_day = Poseidon(ms, contextHash(domain, day))  a new one every UTC day
 */
export type IdScope = 'permanent' | 'daily';

export const DAY_MS = 86_400_000;
/** The wallet takes the neighbouring day only this close to midnight, on its own clock (= the challenge lifetime). */
export const DAY_GRACE_MS = 5 * 60 * 1000;
/** Last day a JavaScript Date can name (8.64e15 ms after 1970), so a day always prints as a date. */
const MAX_DAY = 100_000_000;

/** A day number is an integer: whole UTC days since 1970-01-01. */
export function isDay(day: unknown): day is number {
  return typeof day === 'number' && Number.isInteger(day) && day >= 0 && day < MAX_DAY;
}
export function assertDay(day: unknown): asserts day is number {
  if (!isDay(day)) throw new DomainError('day: must be a whole number of UTC days since 1970-01-01');
}

/** day = floor(unix seconds / 86400), UTC, from a time in milliseconds. */
export function utcDay(nowMs: number = Date.now()): number {
  const day = Math.floor(nowMs / DAY_MS);
  assertDay(day);
  return day;
}

/** The moment (ms) a day ends: the next UTC midnight. A daily ID, and a ban on it, end here. */
export function dayEndMs(day: number): number {
  assertDay(day);
  return (day + 1) * DAY_MS;
}

/** The wallet was asked for the daily ID of a day that is not today. */
export class DayMismatchError extends DomainError {
  constructor(readonly walletDay: number, readonly challengeDay: unknown) {
    super(
      `refusing to prove: the challenge asks for the ID of day ${String(challengeDay)}, and today is day ${walletDay} (UTC). ` +
        'A website that gets the ID of another day can link two days.',
    );
    this.name = 'DayMismatchError';
  }
}

/**
 * The day the wallet proves for. The wallet works out the day itself, from its OWN clock (UTC);
 * the day in the challenge is only checked against it. The neighbouring day is accepted within
 * DAY_GRACE_MS of midnight, so that a login open at midnight, or a clock that is slightly off,
 * still works. Everything else throws DayMismatchError: a website that could ask for yesterday's
 * ID today would link the two days.
 */
export function loginDay(challengeDay: unknown, nowMs: number = Date.now()): number {
  const today = utcDay(nowMs);
  if (!isDay(challengeDay)) throw new DayMismatchError(today, challengeDay);
  if (challengeDay === today) return today;
  const sinceMidnight = nowMs - today * DAY_MS;
  if (challengeDay === today - 1 && sinceMidnight <= DAY_GRACE_MS) return challengeDay;
  if (challengeDay === today + 1 && DAY_MS - sinceMidnight <= DAY_GRACE_MS) return challengeDay;
  throw new DayMismatchError(today, challengeDay);
}
