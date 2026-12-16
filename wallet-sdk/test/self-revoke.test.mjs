/**
 * G-2 regression: self-revocation needs a fresh proof of possession; revocations report
 * success only when the registry write happened.
 *
 * Before the fix (Phase 1 PoC): POST /admin/self-revoke {nullifier, domain} banned ANY
 * nullifier with no proof, and both revoke routes answered success:true even when the
 * registry write failed.
 *
 * Runs the real registry routes on a local port, the verifier's /auth/challenge and
 * revocation routes (Fastify inject), the real circuit, and AuthOrchestrator.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/self-revoke.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
const regRequire = createRequire(resolve(ROOT, 'registry-service/package.json'));
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm'))) };
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_final.zkey'))) };
const P = FieldOperations.FIELD_MODULUS;
const hexToDec = (h) => BigInt('0x' + h).toString();
const toHex = (x) => x.toString(16).padStart(64, '0');
async function quiet(fn) { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } }
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();

// ── registry service (real routes, per-domain trees, signed writes) on a local port ─
const sdkR = regRequire('wallet-sdk');
const { DomainRegistry, setRegistry, domainHashHex } = regRequire(resolve(ROOT, 'registry-service/src/services/domain-registry.ts'));
const verifierKey = sdkR.generateRegistryKeyPair(); // this verifier's registry key (G-1b)
const registry = await quiet(() => DomainRegistry.open({ verifiers: [{ domain: 'bank.example', publicKey: verifierKey.publicKey }] }));
setRegistry(registry);
const DH = await domainHashHex('bank.example');
const tree = { // the bank's tree, read through the registry
  hasNullifier: (nf) => registry.has(DH, nf),
  getNonMembershipProof: (nf) => registry.nonMembershipProof(DH, nf),
};
const reg = regRequire('fastify')({ logger: false });
reg.register(regRequire(resolve(ROOT, 'registry-service/src/routes/nullifier-check.ts')).default, { prefix: '/nullifiers' });
reg.register(regRequire(resolve(ROOT, 'registry-service/src/routes/merkle-proof.ts')).default, { prefix: '/merkle' });
await reg.listen({ port: 0, host: '127.0.0.1' });

// ── holder + issuer; verifier configuration (read when the verifier modules load) ─
const ms = FieldOperations.randomMasterSecret();
const { skHex, pkHex } = bi.issuerKeyGen();
const cred = { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:g2', type: ['VerifiableCredential'],
  issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 } };
const { msg, sPrimeHex } = bi.holderCommit(ms);
const { partial } = bi.issuerBlindSign(skHex, msg, cred);
const sig = bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred));
const issuerPk = bbs.ser.g2FromHex(pkHex);
const ADMIN = 'admin-key-for-tests-0123456789abcdef';
Object.assign(process.env, {
  VERIFIER_DOMAIN: 'bank.example', ADMIN_API_KEY: ADMIN, ISSUER_PUBLIC_KEYS: pkHex, VERIFIER_REGISTRY_KEY: verifierKey.seed,
  VK_SHA256: readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key.sha256'), 'utf8').trim(), // R-3
  REGISTRY_SERVICE_URL: `http://127.0.0.1:${reg.server.address().port}`,
});
const D = PoseidonHash.domainHash('bank.example');
const myNf = toHex(PoseidonHash.deriveNullifier(ms, D));

const ver = vsRequire('fastify')({ logger: false });
ver.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/auth-challenge.ts')).default, { prefix: '/auth' });
ver.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/revocation.ts')).default);
const call = (method, url, payload, headers) => quiet(() => ver.inject({ method, url, payload, headers }));

/** The wallet: fetch a challenge, prove under it with `purpose`. */
async function request(purpose) {
  const ch = (await call('POST', '/auth/challenge', {})).json().challenge;
  const ctx = { challengeId: ch.challengeId, challenge: ch.challenge, registryRoot: ch.registryRoot, purpose };
  const sessionNonce = bbs.randScalar() % P;
  const pkg = ao.proveAuth({ context: ctx, issuerPk, sig, ms, scalars: bi.fullScalars(ms, cred), revealedIdx: [],
    domainHash: D, sessionNonce, pseudonym: PoseidonHash.hash3(ms, sessionNonce, D), nullifier: PoseidonHash.deriveNullifier(ms, D) });
  const lb = ao.snarkLegBInputs(pkg);
  const w = await quiet(() => tree.getNonMembershipProof(lb.nullifier));
  const wt = { type: 'mem' };
  await snarkjs.wtns.calculate({
    pseudonym: hexToDec(lb.pseudonym), nullifier: hexToDec(lb.nullifier), commitmentX: hexToDec(lb.commitmentX), commitmentY: hexToDec(lb.commitmentY),
    registryRoot: hexToDec(lb.registryRoot), challenge: hexToDec(lb.challenge), domainHash: hexToDec(lb.domainHash), sessionNonce: hexToDec(lb.sessionNonce),
    masterSecret: ms.toString(), blindingFactor: hexToDec(lb.blindingFactor),
    lowNullifier: hexToDec(w.lowNullifier), lowNullifierNextValue: hexToDec(w.lowNullifierNextValue), lowNullifierNextIdx: String(w.lowNullifierNextIdx),
    merkleSiblings: w.siblings.map(hexToDec), merklePathIndices: w.pathIndices,
  }, wasm, wt);
  const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wt);
  return JSON.parse(JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg), proof, publicSignals }));
}

console.log('\n=== G-2: self-revocation requires proof of possession ===');
const victimNf = toHex(PoseidonHash.deriveNullifier(FieldOperations.randomMasterSecret(), D));
const old = await call('POST', '/admin/self-revoke', { nullifier: victimNf, domain: 'bank.example' });
assert.notEqual(old.statusCode, 200);
assert.equal(tree.hasNullifier(victimNf), false);
ok(`the Phase 1 request (someone else's nullifier, no proof) → ${old.statusCode}; nothing revoked`);

const loginProof = await request('login');
assert.equal((await call('POST', '/admin/self-revoke', loginProof)).statusCode, 401);
assert.equal(tree.hasNullifier(myNf), false);
ok('a LOGIN proof cannot be used to self-revoke (purpose is bound) → 401');

delete process.env.ISSUER_PUBLIC_KEYS;
const noTrust = await call('POST', '/admin/self-revoke', await request('self-revoke'));
process.env.ISSUER_PUBLIC_KEYS = pkHex;
assert.equal(noTrust.statusCode, 503);
ok('no ISSUER_PUBLIC_KEYS → 503 (fail closed)');

const good = await request('self-revoke');
const res = await call('POST', '/admin/self-revoke', good);
assert.equal(res.statusCode, 200, JSON.stringify(res.json()));
assert.equal(res.json().record.nullifier, myNf, 'the revoked nullifier is the one in the verified proof');
assert.equal(tree.hasNullifier(myNf), true);
ok('a fresh self-revoke proof → 200, and exactly the prover\'s own nullifier is now in the registry');

assert.equal((await call('POST', '/admin/self-revoke', good)).statusCode, 401);
ok('replaying the self-revoke request → 401 (challenge consumed)');

console.log('\n=== G-2: success only when the registry write happened ===');
const adminRevoke = (nf) => call('POST', '/admin/revoke', { nullifier: nf, domain: 'bank.example', reason: 't' }, { 'x-admin-key': ADMIN });
const other = toHex(PoseidonHash.deriveNullifier(FieldOperations.randomMasterSecret(), D));
assert.equal((await adminRevoke(other)).statusCode, 200);
assert.equal(tree.hasNullifier(other), true);
const bad = await adminRevoke('f'.repeat(64)); // ≥ 2^252: refused before anything is written (G-1a)
assert.equal(bad.statusCode, 400);
const foreign = await call('POST', '/admin/revoke', { nullifier: toHex(7n), domain: 'shop.example', reason: 't' }, { 'x-admin-key': ADMIN });
assert.equal(foreign.statusCode, 400, 'a verifier can only ban in its own domain (G-1b)');
await reg.close(); // registry down
const down = await adminRevoke(toHex(12345n));
assert.equal(down.statusCode, 502);
assert.equal(down.json().success, false);
ok('admin revoke: 200 when written (signed, own domain); invalid nullifier or foreign domain → 400; registry outage → 502 success:false');

await ver.close();
console.log(`\n${passed} passed`);
process.exit(0);
