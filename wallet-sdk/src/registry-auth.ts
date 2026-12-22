/**
 * registry-auth.ts — authenticated writes to the revocation registry (G-1b).
 *
 * The registry keeps one indexed Merkle tree per domainHash. Only the verifier that owns a
 * domain may add nullifiers to that domain's tree: each write is an Ed25519 signature, by the
 * key the registry has on file for that domain, over
 *
 *     "HALP_REGISTRY_WRITE_V1\n" domainHash "\n" nullifier "\n" ts "\n" nonce "\n" reason
 *
 * (domainHash and nullifier as 64 lowercase hex, ts = Unix ms, nonce = 32 hex). The registry
 * accepts ts within ±REGISTRY_WRITE_WINDOW_MS and each nonce once inside that window; a replay
 * after the window is refused by the timestamp, and re-adding an existing nullifier is a no-op
 * (409) anyway. Node's built-in Ed25519 — no dependency.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, KeyObject } from 'crypto';
import { FieldOperations } from './crypto-utils';

export const REGISTRY_WRITE_WINDOW_MS = 60_000;
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');   // Ed25519 SubjectPublicKeyInfo
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex'); // Ed25519 PrivateKeyInfo

export interface RegistryWrite {
  domainHash: string;
  nullifier: string;
  ts: number;
  nonce: string;
  reason: string;
  signature: string; // base64
}

export class RegistryAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegistryAuthError';
  }
}

const HEX64 = /^[0-9a-f]{64}$/;

export function registryWriteMessage(w: Omit<RegistryWrite, 'signature'>): Buffer {
  return Buffer.from(['HALP_REGISTRY_WRITE_V1', w.domainHash, w.nullifier, String(w.ts), w.nonce, w.reason].join('\n'), 'utf8');
}

/** A new verifier key pair, both halves as base64 of the raw 32 bytes. */
export function generateRegistryKeyPair(): { seed: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const seed = privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(PKCS8_PREFIX.length);
  const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX.length);
  return { seed: Buffer.from(seed).toString('base64'), publicKey: Buffer.from(pub).toString('base64') };
}

function raw32(b64: unknown, what: string): Buffer {
  if (typeof b64 !== 'string') throw new RegistryAuthError(`${what} must be base64 of 32 bytes`);
  const b = Buffer.from(b64, 'base64');
  if (b.length !== 32 || b.toString('base64') !== b64.replace(/\s/g, '')) throw new RegistryAuthError(`${what} must be base64 of 32 bytes`);
  return b;
}

export function registryPrivateKey(seedB64: string): KeyObject {
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw32(seedB64, 'signing seed')]), format: 'der', type: 'pkcs8' });
}
export function registryPublicKey(publicB64: string): KeyObject {
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw32(publicB64, 'public key')]), format: 'der', type: 'spki' });
}
/** The public half of a seed (to put in the registry's configuration). */
export function registryPublicKeyOf(seedB64: string): string {
  const der = createPublicKey(registryPrivateKey(seedB64)).export({ format: 'der', type: 'spki' });
  return Buffer.from(der.subarray(SPKI_PREFIX.length)).toString('base64');
}

/** Build a signed write (verifier side). */
export function signRegistryWrite(
  key: KeyObject,
  fields: { domainHash: string; nullifier: string; reason?: string },
  now: number = Date.now(),
): RegistryWrite {
  if (!HEX64.test(fields.domainHash)) throw new RegistryAuthError('domainHash must be 64 lowercase hex');
  if (!HEX64.test(fields.nullifier)) throw new RegistryAuthError('nullifier must be 64 lowercase hex');
  const w = { domainHash: fields.domainHash, nullifier: fields.nullifier, ts: now, nonce: randomBytes(16).toString('hex'), reason: (fields.reason ?? '').slice(0, 200) };
  return { ...w, signature: sign(null, registryWriteMessage(w), key).toString('base64') };
}

/** Check a write's shape, freshness and signature (registry side). Throws RegistryAuthError. */
export function verifyRegistryWrite(key: KeyObject, body: unknown, now: number = Date.now()): RegistryWrite {
  const fail = (m: string): never => { throw new RegistryAuthError(m); };
  if (typeof body !== 'object' || body === null) fail('body must be an object');
  const w = body as Record<string, unknown>;
  const keys = Object.keys(w).sort().join(',');
  if (keys !== 'domainHash,nonce,nullifier,reason,signature,ts') fail('body must have exactly domainHash, nullifier, ts, nonce, reason, signature');
  if (typeof w.domainHash !== 'string' || !HEX64.test(w.domainHash)) fail('domainHash must be 64 lowercase hex');
  if (typeof w.nullifier !== 'string' || !HEX64.test(w.nullifier)) fail('nullifier must be 64 lowercase hex');
  if (typeof w.ts !== 'number' || !Number.isSafeInteger(w.ts)) fail('ts must be an integer (Unix ms)');
  if (Math.abs(now - (w.ts as number)) > REGISTRY_WRITE_WINDOW_MS) fail('ts is outside the accepted window');
  if (typeof w.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(w.nonce)) fail('nonce must be 32 lowercase hex');
  if (typeof w.reason !== 'string' || w.reason.length > 200) fail('reason must be a string of at most 200 characters');
  if (typeof w.signature !== 'string') fail('signature missing');
  const sig = Buffer.from(w.signature as string, 'base64');
  if (sig.length !== 64) fail('signature must be 64 bytes');
  const msg = registryWriteMessage(w as unknown as RegistryWrite);
  if (!verify(null, msg, key, sig)) fail('signature does not verify for this domain\'s key');
  return w as unknown as RegistryWrite;
}

// ── Canonical nullifier key (G-1a), shared by the registry and the verifier ──

/**
 * Nullifiers are Poseidon outputs, so elements of the SNARK's field: below q (halp-auth.circom).
 * The bound is what keeps one ban from being dodged by a second spelling: Nf + q is refused.
 */
export const NULLIFIER_BOUND = FieldOperations.FIELD_MODULUS;

export class InvalidNullifierError extends Error {
  constructor(message: string) {
    super(`invalid nullifier: ${message}`);
    this.name = 'InvalidNullifierError';
  }
}

/**
 * The ONE key for a nullifier (G-1a): 64 lowercase hex characters of a value in (0, q).
 * Accepts hex with or without 0x, any case, with or without leading zeros. The registry used
 * to key by the raw string, so "0x…UPPER" of an existing value became a SECOND leaf with the
 * same value (corrupting the sorted list) and a leading-zero-stripped spelling read as unused.
 */
export function canonicalNullifier(input: unknown): string {
  if (typeof input !== 'string') throw new InvalidNullifierError('must be a hex string');
  const h = input.startsWith('0x') || input.startsWith('0X') ? input.slice(2) : input;
  if (!/^[0-9a-fA-F]{1,64}$/.test(h)) throw new InvalidNullifierError('must be 1–64 hex digits');
  const v = BigInt('0x' + h);
  if (v === 0n) throw new InvalidNullifierError('0 is not a nullifier');
  if (v >= NULLIFIER_BOUND) throw new InvalidNullifierError('must be below q (the SNARK field)');
  return v.toString(16).padStart(64, '0');
}

