/**
 * Verifier secrets. The loader lives in wallet-sdk (shared with the issuer); this module only
 * owns the verifier's ADMIN_API_KEY.
 */
import { loadSecret, LoadedSecret } from 'wallet-sdk';
export { loadSecret, secretsEqual, SecretConfigError, MIN_SECRET_BYTES } from 'wallet-sdk';
export type { LoadedSecret } from 'wallet-sdk';

let adminKey: LoadedSecret | undefined;

/** ADMIN_API_KEY, loaded once (app.ts loads it at startup so a missing key stops the service). */
export function adminApiKey(): string {
  if (!adminKey) adminKey = loadSecret('ADMIN_API_KEY', process.env, { printGenerated: true });
  return adminKey.value;
}
