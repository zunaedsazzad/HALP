/**
 * The verifier's Ed25519 key for writing to the registry (G-1b).
 *
 * VERIFIER_REGISTRY_KEY = base64 of a 32-byte Ed25519 seed. The registry must list the matching
 * public key for this verifier's domain in REGISTRY_VERIFIERS. Required: without it no ban can
 * be written, so the service refuses to start — except with NODE_ENV=development, where a random
 * key is generated and its public half printed (paste it into the registry's REGISTRY_VERIFIERS).
 * Generate one:  node -e "console.log(require('wallet-sdk').generateRegistryKeyPair())"
 */
import { KeyObject } from 'crypto';
import { generateRegistryKeyPair, registryPrivateKey, registryPublicKeyOf } from 'wallet-sdk';
import { verifierDomain } from './verifier-domain';

let cached: { key: KeyObject; publicKey: string } | undefined;

export function registrySigningKey(env: NodeJS.ProcessEnv = process.env): { key: KeyObject; publicKey: string } {
  if (cached) return cached;
  const raw = env.VERIFIER_REGISTRY_KEY;
  if (raw) {
    cached = { key: registryPrivateKey(raw.trim()), publicKey: registryPublicKeyOf(raw.trim()) };
  } else if (env.NODE_ENV === 'development') {
    const kp = generateRegistryKeyPair();
    cached = { key: registryPrivateKey(kp.seed), publicKey: kp.publicKey };
    const bar = '!'.repeat(78);
    console.warn(
      `\n${bar}\n!! VERIFIER_REGISTRY_KEY is not set. NODE_ENV=development, so a RANDOM registry key was\n` +
        '!! generated for this process. Bans are refused (403) unless the registry lists it:\n' +
        `!!   REGISTRY_VERIFIERS='[{"domain":"${verifierDomain()}","publicKey":"${kp.publicKey}"}]'\n${bar}\n`,
    );
  } else {
    throw new Error(
      'VERIFIER_REGISTRY_KEY is required (base64 Ed25519 seed; the registry lists its public key for this domain). ' +
        'Generate one with: node -e "console.log(require(\'wallet-sdk\').generateRegistryKeyPair())"',
    );
  }
  return cached;
}

/** Tests only. */
export function _resetRegistryKeyForTests(): void {
  cached = undefined;
}
