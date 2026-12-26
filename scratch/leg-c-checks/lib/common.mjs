// Shared helpers for the Leg C checks (scratch/leg-c-checks; copied from scratch/leg-c-decision/lib/common.mjs). Loads the REAL SDK
// modules from wallet-sdk/dist (Leg A = bbs-noble, Poseidon = poseidon-hash, the pinned prover =
// vk-pin) and the repo's snarkjs. Nothing here writes outside scratch/leg-c-checks.
//
// Secrets rule: no function here prints, logs or returns ms, r, v or any nonce to a caller that
// sends data. Test code compares them in memory only.
import { createRequire } from 'module';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { readFileSync } from 'fs';
import { randomBytes } from 'crypto';

export const HERE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const ROOT = resolve(HERE, '../..');
export const SDK = resolve(ROOT, 'wallet-sdk');
export const require = createRequire(resolve(SDK, 'package.json'));
export const snarkjs = require('snarkjs');
export const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
export const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
export const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
export const cgb = require(resolve(SDK, 'dist/crossgroup-bounded.js'));
export const jj = require(resolve(SDK, 'dist/jubjub-noble.js'));
export const vkpin = require(resolve(SDK, 'dist/vk-pin.js'));
export const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
export const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
export const { loginDomain } = require(resolve(SDK, 'dist/domain.js'));
export const { sha256, sha512 } = require('@noble/hashes/sha2.js');
export const { bls12_381: bls } = require('@noble/curves/bls12-381.js');
export const { pippenger } = await import(resolve(SDK, 'node_modules/@noble/curves/abstract/curve.js'));

export const Q = FieldOperations.FIELD_MODULUS; // BLS12-381 scalar field = circuit field = BBS+ message field
if (Q !== bbs.ORDER || Q !== bls.fields.Fr.ORDER) throw new Error('field mismatch');
export const L_J = jj.L_J;
export const G1 = bls.G1.Point;
export const G2 = bls.G2.Point;

export const REAL = {
  wasm: resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm'),
  zkey: resolve(ROOT, 'circuits/build/halp-auth_final.zkey'),
  vk: resolve(ROOT, 'circuits/build/verification_key.json'),
  pin: resolve(ROOT, 'circuits/build/verification_key.sha256'),
};
// This folder's own dev build of the A1 circuit (setup.mjs). vkD1/pinD1 = the vk WITH δ1 and its pin.
export const A1 = {
  wasm: resolve(HERE, 'build/halp-auth-a1_js/halp-auth-a1.wasm'),
  zkey: resolve(HERE, 'build/a1_final.zkey'),
  r1cs: resolve(HERE, 'build/halp-auth-a1.r1cs'),
  vk: resolve(HERE, 'build/a1_verification_key.json'),
  pin: resolve(HERE, 'build/a1_verification_key.sha256'),
  vkD1: resolve(HERE, 'build/a1_verification_key_with_delta1.json'),
  pinD1: resolve(HERE, 'build/a1_verification_key_with_delta1.sha256'),
};

export const mem = (f) => ({ type: 'mem', data: new Uint8Array(readFileSync(f)) });
export const readJson = (f) => JSON.parse(readFileSync(f, 'utf8'));
export const readPin = (f) => readFileSync(f, 'utf8').trim();

// ── scalars and encodings ────────────────────────────────────────────────────
export const modq = (x) => ((x % Q) + Q) % Q;
export const randQ = () => modq(BigInt('0x' + randomBytes(48).toString('hex')));
export const rand128 = () => BigInt('0x' + randomBytes(16).toString('hex'));
export const s32 = (x) => Uint8Array.from(Buffer.from(x.toString(16).padStart(64, '0'), 'hex'));
export const hex64 = (x) => x.toString(16).padStart(64, '0');
export const utf8 = (s) => new TextEncoder().encode(s);
export const lp = (b) => { const o = new Uint8Array(4 + b.length); new DataView(o.buffer).setUint32(0, b.length, false); o.set(b, 4); return o; };
export function concat(parts) {
  let n = 0; for (const p of parts) n += p.length;
  const out = new Uint8Array(n); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
export const big = (b) => BigInt('0x' + Buffer.from(b).toString('hex'));
/** mod-q challenge from 512 hash bits (bias < 2^-256). */
export const challengeModQ = (t) => modq(big(sha512(t)));
/** Same as the real orchestrator's SNARK binding: SHA256("HALP_SNARK_BIND_V1" ‖ transcript) mod q. */
export const snarkBind = (t) => big(sha256(concat([utf8('HALP_SNARK_BIND_V1'), t]))) % Q;

// noble ↔ snarkjs JSON
export const g1FromSnark = (p) => G1.fromAffine({ x: BigInt(p[0]), y: BigInt(p[1]) });
export const g1ToSnark = (P) => { const a = P.toAffine(); return [a.x.toString(), a.y.toString(), '1']; };
export const g2FromSnark = (p) => G2.fromAffine({
  x: bls.fields.Fp2.create({ c0: BigInt(p[0][0]), c1: BigInt(p[0][1]) }),
  y: bls.fields.Fp2.create({ c0: BigInt(p[1][0]), c1: BigInt(p[1][1]) }),
});
export const g2ToSnark = (P) => { const a = P.toAffine(); return [[a.x.c0.toString(), a.x.c1.toString()], [a.y.c0.toString(), a.y.c1.toString()], ['1', '0']]; };

// ── stats ────────────────────────────────────────────────────────────────────
export function stats(a) {
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.floor(p * (s.length - 1) + 0.5))];
  const mean = a.reduce((x, y) => x + y, 0) / a.length;
  return { n: a.length, median: s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2, mean, p05: q(0.05), p95: q(0.95), min: s[0], max: s[s.length - 1], raw: a };
}

// ── fixtures shared by every option ─────────────────────────────────────────
export const sampleVC = () => ({
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  id: 'urn:uuid:halp-eval', type: ['VerifiableCredential', 'IdentityCredential'],
  issuer: { id: 'did:example:issuer' }, validFrom: '2026-08-12T00:00:00Z',
  credentialSubject: { id: 'nym:eval', name: 'Alice', age: 30, country: 'BD' },
});

let ctr = 0;
/** A verifier challenge record as ChallengeManager issues it (uniform below q). */
export function newContext(purpose = 'login') {
  let x;
  do { const b = randomBytes(32); b[0] &= 0x7f; x = BigInt('0x' + b.toString('hex')); } while (x >= Q);
  return { challengeId: `ch_lcc_${++ctr}`, challenge: hex64(x), purpose };
}

/** One blind-issued credential (dev issuer key), ms of `msBits` bits. */
export function issue(msBits = 128) {
  const ms = msBits >= 255 ? randQ() : bbs.randScalar() % (1n << BigInt(msBits));
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = sampleVC();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
  if (!bi.verifyCredentialSig(pkHex, sigStored, ms, cred)) throw new Error('issuance failed');
  return { ms, pkHex, pk: bbs.ser.g2FromHex(pkHex), cred, sigStored, sig: bi.deserializeSig(sigStored), scalars: bi.fullScalars(ms, cred) };
}

export async function initPoseidon() {
  await PoseidonHash.init();
  const DOMAIN = loginDomain('https://relying-party.example.com');
  return { DOMAIN, domainHash: await PoseidonHash.domainHashAsync(DOMAIN) };
}

export const quiet = async (fn) => {
  const l = console.log, w = console.warn, e = console.error;
  console.log = console.warn = console.error = () => {};
  try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; }
};
