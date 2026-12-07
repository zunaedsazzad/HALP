/**
 * Required secrets for HALP services (verifier: G-9 JWT_SECRET, G-2 ADMIN_API_KEY; issuer:
 * ISSUER_POLICY_SECRET, R-2). Shared here so no service keeps its own copy.
 *
 * Fail closed: a secret must be set and at least 32 bytes long, and known placeholder values
 * are refused even when long enough. Only with NODE_ENV=development may a missing secret be
 * replaced, and then by a RANDOM per-process value (never a constant), with a loud warning.
 * A secret that is set but weak is refused in every mode: that is a misconfiguration, not a
 * missing value.
 *
 * Generate one with:  openssl rand -base64 48
 */
import { randomBytes, createHash, timingSafeEqual } from 'crypto';

export const MIN_SECRET_BYTES = 32;
const KNOWN_PLACEHOLDERS = new Set(['dev-secret', 'halp-admin-dev-key', 'dev-shared-secret', 'changeme', 'secret', 'password']);

export class SecretConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecretConfigError';
  }
}

export interface LoadedSecret {
  value: string;
  /** true when this is a random development fallback, not configuration */
  generated: boolean;
}

export function loadSecret(name: string, env: NodeJS.ProcessEnv = process.env, opts: { printGenerated?: boolean } = {}): LoadedSecret {
  const raw = env[name];
  if (raw !== undefined && raw !== '') {
    if (KNOWN_PLACEHOLDERS.has(raw.trim().toLowerCase())) {
      throw new SecretConfigError(`${name} is set to a known placeholder value; generate one with: openssl rand -base64 48`);
    }
    if (Buffer.byteLength(raw, 'utf8') < MIN_SECRET_BYTES) {
      throw new SecretConfigError(`${name} must be at least ${MIN_SECRET_BYTES} bytes; generate one with: openssl rand -base64 48`);
    }
    return { value: raw, generated: false };
  }
  if (env.NODE_ENV === 'development') {
    const value = randomBytes(MIN_SECRET_BYTES).toString('base64url');
    const bar = '!'.repeat(78);
    console.warn(
      `\n${bar}\n!! ${name} is not set. NODE_ENV=development, so a RANDOM value was generated for this\n` +
        '!! process only. It changes on every restart. Never run like this in production.\n' +
        (opts.printGenerated ? `!! ${name} for this process: ${value}\n` : '') +
        `${bar}\n`,
    );
    return { value, generated: true };
  }
  throw new SecretConfigError(
    `${name} is required (at least ${MIN_SECRET_BYTES} bytes; generate with: openssl rand -base64 48), ` +
      'or set NODE_ENV=development for local testing.',
  );
}

/** Constant-time comparison of two secrets of any length (compares their SHA-256 digests). */
export function secretsEqual(given: unknown, expected: string): boolean {
  if (typeof given !== 'string' || given.length === 0) return false;
  const a = createHash('sha256').update(given, 'utf8').digest();
  const b = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(a, b);
}

