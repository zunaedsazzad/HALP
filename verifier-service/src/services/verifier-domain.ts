/**
 * The verifier's own login domain (G-12).
 *
 * Every challenge this verifier issues, and every proof it accepts, is for ONE domain: the
 * canonical form of VERIFIER_DOMAIN. A domain sent by a client is never used; it may only
 * be checked against this one. This is what stops a banned holder from asking for
 * "BANK.example" or "bank.example." to get a fresh nullifier, and what makes the G-11
 * domainHash check meaningful.
 *
 * VERIFIER_DOMAIN is required. Without it the service refuses to start, unless
 * NODE_ENV=development, in which case it falls back to "localhost" with a loud warning.
 */
import { canonicalizeDomain, IdScope } from 'wallet-sdk';

export const DEV_FALLBACK_DOMAIN = 'localhost';

/** Resolve and canonicalize the configured domain. Throws if it is missing (outside development) or invalid. */
export function loadVerifierDomain(env: NodeJS.ProcessEnv = process.env): string {
  const raw = env.VERIFIER_DOMAIN;
  if (raw !== undefined && raw !== '') {
    try {
      return canonicalizeDomain(raw);
    } catch (e) {
      throw new Error(`VERIFIER_DOMAIN=${JSON.stringify(raw)} is not a valid domain: ${(e as Error).message}`);
    }
  }
  if (env.NODE_ENV === 'development') {
    const bar = '!'.repeat(78);
    console.warn(
      `\n${bar}\n` +
        `!! VERIFIER_DOMAIN is not set. NODE_ENV=development, so this verifier uses "${DEV_FALLBACK_DOMAIN}".\n` +
        '!! Every login domain, nullifier and ban is tied to that value. NEVER run like this in\n' +
        '!! production: set VERIFIER_DOMAIN to the exact host wallets connect to.\n' +
        `${bar}\n`,
    );
    return DEV_FALLBACK_DOMAIN;
  }
  throw new Error(
    'VERIFIER_DOMAIN is required: set it to the exact host wallets reach this verifier at ' +
      '(e.g. VERIFIER_DOMAIN=bank.example), or set NODE_ENV=development for local testing.',
  );
}

let cached: string | undefined;

/** The canonical domain of this verifier (loaded once; app.ts loads it at startup). */
export function verifierDomain(): string {
  if (cached === undefined) cached = loadVerifierDomain();
  return cached;
}

/**
 * Which ID this verifier asks for (docs/daily-ids.md):
 *   permanent (default)  one ID per holder, the same at every login: websites with accounts
 *   daily                a new ID per holder every UTC day: websites that only need a limit per day
 * VERIFIER_ID_SCOPE; anything else refuses to start. A wallet that already gave this website one
 * type refuses the other, and bans do not carry over, so choose before the first login.
 */
export function loadVerifierIdScope(env: NodeJS.ProcessEnv = process.env): IdScope {
  const raw = env.VERIFIER_ID_SCOPE;
  if (raw === undefined || raw === '') return 'permanent';
  if (raw === 'permanent' || raw === 'daily') return raw;
  throw new Error(`VERIFIER_ID_SCOPE=${JSON.stringify(raw)} is not valid: use "permanent" (default) or "daily"`);
}

let cachedScope: IdScope | undefined;

/** The ID type of this verifier (loaded once; app.ts loads it at startup). */
export function verifierIdScope(): IdScope {
  if (cachedScope === undefined) cachedScope = loadVerifierIdScope();
  return cachedScope;
}

/**
 * Policy for a client-supplied domain in a challenge or verification request: absent is
 * fine (the configured domain is used); present must canonicalize to the configured domain.
 */
export function checkClientDomain(
  requested: unknown,
  configured: string = verifierDomain(),
): { ok: true; domain: string } | { ok: false; error: string } {
  if (requested === undefined || requested === null || requested === '') return { ok: true, domain: configured };
  let canonical: string;
  try {
    canonical = canonicalizeDomain(String(requested));
  } catch (e) {
    return { ok: false, error: `Invalid domain: ${(e as Error).message}` };
  }
  if (canonical !== configured) {
    return { ok: false, error: `This verifier only issues and accepts proofs for "${configured}", not "${canonical}"` };
  }
  return { ok: true, domain: configured };
}
