// Shared fixtures for the .mjs tests (A1, 2026-12-26): the real SDK (dist), the real dev keys of
// circuits/build, blind issuance, verifier contexts, honest login inputs, the test-only adversary.
// Run every test from wallet-sdk/ after `npm run build`. Nothing here prints a secret.
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { randomBytes } from 'crypto';

export const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const ROOT = resolve(SDK, '..');
export const require = createRequire(resolve(SDK, 'package.json'));
export const snarkjs = require('snarkjs');
export const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
export const gc = require(resolve(SDK, 'dist/groth16-committed.js'));
export const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
export const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
export const vkpin = require(resolve(SDK, 'dist/vk-pin.js'));
export const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
export const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
export const { loginDomain } = require(resolve(SDK, 'dist/domain.js'));
export const Q = FieldOperations.FIELD_MODULUS;

export const BUILD = resolve(ROOT, 'circuits/build');
export const PATHS = {
  wasm: resolve(BUILD, 'halp-auth_js/halp-auth.wasm'),
  zkey: resolve(BUILD, 'halp-auth_final.zkey'),
  r1cs: resolve(BUILD, 'halp-auth.r1cs'),
  sym: resolve(BUILD, 'halp-auth.sym'),
  vk: resolve(BUILD, 'verification_key.json'),
  pin: resolve(BUILD, 'verification_key.sha256'),
  vkD1: resolve(BUILD, 'verification_key_with_delta1.json'),
  pinD1: resolve(BUILD, 'verification_key_with_delta1.sha256'),
  // what the verifier service loads
  vsVkD1: resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.json'),
  vsPinD1: resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.sha256'),
};
export const mem = (f) => ({ type: 'mem', data: new Uint8Array(readFileSync(f)) });
export const readJson = (f) => JSON.parse(readFileSync(f, 'utf8'));
export const readPin = (f) => readFileSync(f, 'utf8').trim();
export const PIN_D1 = readPin(PATHS.pinD1);

/** The wallet's prover: the zkey and wasm opened under the published VK_SHA256_D1. */
export const openWallet = (zkey = mem(PATHS.zkey), pinD1 = PIN_D1) => gc.openCommittedProver(zkey, mem(PATHS.wasm), pinD1);
/** The website's key: verification_key_with_delta1.json under VK_SHA256_D1. */
export const verifierKey = (file = PATHS.vkD1, pinD1 = PIN_D1) => gc.loadVerifierKey(readJson(file), pinD1);

export const toHex = (x) => x.toString(16).padStart(64, '0');
export const hexToBig = (h) => BigInt('0x' + h);
export const modq = (x) => ((x % Q) + Q) % Q;

export const sampleVC = (subject = { id: 'nym:x', name: 'Alice', age: 30, country: 'BD' }) => ({
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  id: 'urn:uuid:halp-test', type: ['VerifiableCredential', 'IdentityCredential'],
  issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z',
  credentialSubject: subject,
});

/** One blind-issued credential. `ms` defaults to a new secret (uniform mod q); pass one to fix it. */
export function issue(ms = FieldOperations.randomMasterSecret(), issuer = bi.issuerKeyGen()) {
  const cred = sampleVC();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(issuer.skHex, msg, cred);
  const sigStored = bi.holderUnblind(issuer.pkHex, partial, sPrimeHex, ms, cred);
  if (!bi.verifyCredentialSig(issuer.pkHex, sigStored, ms, cred)) throw new Error('issuance failed');
  return { ms, pkHex: issuer.pkHex, skHex: issuer.skHex, issuerPk: bbs.ser.g2FromHex(issuer.pkHex), cred, sig: bi.deserializeSig(sigStored), scalars: bi.fullScalars(ms, cred) };
}

let ctr = 0;
/** A verifier challenge record as ChallengeManager issues it (uniform below q). */
export function newContext(purpose = 'login') {
  let x;
  do { const b = randomBytes(32); b[0] &= 0x7f; x = BigInt('0x' + b.toString('hex')); } while (x >= Q);
  return { challengeId: `ch_test_${++ctr}`, challenge: toHex(x), purpose };
}

/** proveAuth input for holder X at domainHash dh. `msCircuit` sets the ms that P and Nf are computed from. */
export function loginInput(X, dh, { ctx = newContext(), revealedIdx = [1], msCircuit = X.ms, sessionNonce = FieldOperations.randomScalar() } = {}) {
  return {
    context: ctx, issuerPk: X.issuerPk, sig: X.sig, ms: X.ms, scalars: X.scalars, revealedIdx, domainHash: dh, sessionNonce,
    pseudonym: PoseidonHash.hash3(msCircuit, sessionNonce, dh), nullifier: PoseidonHash.deriveNullifier(msCircuit, dh),
  };
}
export const expectation = (input, dh = input.domainHash) => ({ ...input.context, domainHash: dh });

/** An honest login: { pkg, wire, input }. */
export async function honestLogin(wallet, X, dh, opts) {
  const input = loginInput(X, dh, opts);
  const pkg = await ao.proveAuth(input, wallet);
  return { pkg, wire: JSON.parse(JSON.stringify(ao.toWire(pkg))), input };
}

/** Parse a wire package and verify it (what a website does, minus the ban list). Parse failure → reason 'parse'. */
export async function verifyWire(pk, wire, expected, key) {
  let pkg;
  try { pkg = ao.parseAuthPackage(wire); } catch { return { ok: false, reason: 'parse' }; }
  return ao.verifyLogin(pk, pkg, expected, key);
}

const { makeAdversary } = require(resolve(SDK, 'test/lib/adversary.cjs'));
export const adversary = makeAdversary({ ao, bbs, gc, FieldOperations, snarkjs });

/** Offset and size of one section of a snarkjs zkey ([type u32][size u64][data] after a 12-byte header). */
export function zkeySection(data, type) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 12;
  for (let i = 0, n = dv.getUint32(8, true); i < n; i++) {
    const t = dv.getUint32(o, true), size = Number(dv.getBigUint64(o + 4, true));
    if (t === type) return { off: o + 12, size };
    o += 12 + size;
  }
  throw new Error(`zkey has no section ${type}`);
}

/** Wire index of a signal name in the .sym file (columns: label, wire, component, name). */
export function wireOf(name, symFile = PATHS.sym) {
  for (const line of readFileSync(symFile, 'utf8').split('\n')) {
    const [, wire, , n] = line.split(',');
    if (n === name) return Number(wire);
  }
  throw new Error(`signal ${name} not in ${symFile}`);
}

export const quiet = async (fn) => {
  const l = console.log, w = console.warn, e = console.error;
  console.log = console.warn = console.error = () => {};
  try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; }
};

/** The verifier service's own modules (TypeScript, via its ts-node). */
export function verifierService() {
  const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
  vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
  const r = (p) => vsRequire(resolve(ROOT, 'verifier-service/src', p));
  return { vsRequire, r, ...r('services/auth-checks.ts'), ...r('services/challenge-manager.ts') };
}
