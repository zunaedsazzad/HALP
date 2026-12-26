/**
 * G-2 regression: self-revocation needs a fresh proof of possession; revocations report
 * success only when the registry write happened.
 *
 * Before the fix (Phase 1 PoC): POST /admin/self-revoke {nullifier, domain} banned ANY
 * nullifier with no proof, and both revoke routes answered success:true even when the
 * registry write failed.
 *
 * Runs the real registry routes on a local port, the verifier's /auth/challenge and
 * revocation routes (Fastify inject, and one request over a real socket), the real circuit, and
 * AuthOrchestrator. A1 (2026-12-26): the request is { challengeId, package } (no proof or
 * publicSignals), the key is pinned by VK_SHA256_D1, and the HTTP exchange is searched for ms.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/self-revoke.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import { searchMs, capture } from './lib/ms-search.mjs';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
const regRequire = createRequire(resolve(ROOT, 'registry-service/package.json'));
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
const gc = require(resolve(SDK, 'dist/groth16-committed.js'));
const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm'))) };
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_final.zkey'))) };
const PIN_D1 = readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.sha256'), 'utf8').trim();
const wallet = await gc.openCommittedProver(zkey, wasm, PIN_D1);
const toHex = (x) => x.toString(16).padStart(64, '0');
async function quiet(fn) { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } }
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();

// ── registry service (real routes, per-domain ban lists, signed writes) on a local port ─
const sdkR = regRequire('wallet-sdk');
const { DomainRegistry, setRegistry, domainHashHex } = regRequire(resolve(ROOT, 'registry-service/src/services/domain-registry.ts'));
const verifierKey = sdkR.generateRegistryKeyPair(); // this verifier's registry key (G-1b)
const registry = await quiet(() => DomainRegistry.open({ verifiers: [{ domain: 'bank.example', publicKey: verifierKey.publicKey }] }));
setRegistry(registry);
const DH = await domainHashHex('bank.example');
const banned = (nf) => registry.has(DH, nf); // the bank's ban list
const reg = regRequire('fastify')({ logger: false });
reg.register(regRequire(resolve(ROOT, 'registry-service/src/routes/nullifier-check.ts')).default, { prefix: '/nullifiers' });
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
  VK_SHA256_D1: PIN_D1, // R-3: the pin of verification_key_with_delta1.json
  REGISTRY_SERVICE_URL: `http://127.0.0.1:${reg.server.address().port}`,
});
const D = PoseidonHash.domainHash('bank.example');
const myNf = toHex(PoseidonHash.deriveNullifier(ms, D));

const ver = vsRequire('fastify')({ logger: false });
ver.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/auth-challenge.ts')).default, { prefix: '/auth' });
ver.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/revocation.ts')).default);
ver.register(vsRequire(resolve(ROOT, 'verifier-service/src/routes/proof-verification.ts')).default, { prefix: '/proof' });
const call = (method, url, payload, headers) => quiet(() => ver.inject({ method, url, payload, headers }));

/** The wallet: fetch a challenge, prove under it with `purpose`. */
async function request(purpose) {
  const ch = (await call('POST', '/auth/challenge', {})).json().challenge;
  const ctx = { challengeId: ch.challengeId, challenge: ch.challenge, purpose };
  const sessionNonce = FieldOperations.randomScalar();
  const pkg = await ao.proveAuth({ context: ctx, issuerPk, sig, ms, scalars: bi.fullScalars(ms, cred), revealedIdx: [],
    domainHash: D, sessionNonce, pseudonym: PoseidonHash.hash3(ms, sessionNonce, D), nullifier: PoseidonHash.deriveNullifier(ms, D) }, wallet);
  return JSON.parse(JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg) }));
}

console.log('\n=== G-2: self-revocation requires proof of possession ===');
const victimNf = toHex(PoseidonHash.deriveNullifier(FieldOperations.randomMasterSecret(), D));
const old = await call('POST', '/admin/self-revoke', { nullifier: victimNf, domain: 'bank.example' });
assert.notEqual(old.statusCode, 200);
assert.equal(banned(victimNf), false);
ok(`the Phase 1 request (someone else's nullifier, no proof) → ${old.statusCode}; nothing revoked`);

const loginProof = await request('login');
assert.equal((await call('POST', '/admin/self-revoke', loginProof)).statusCode, 401);
assert.equal(banned(myNf), false);
ok('a LOGIN proof cannot be used to self-revoke (purpose is bound) → 401');

delete process.env.ISSUER_PUBLIC_KEYS;
const noTrust = await call('POST', '/admin/self-revoke', await request('self-revoke'));
process.env.ISSUER_PUBLIC_KEYS = pkHex;
assert.equal(noTrust.statusCode, 503);
ok('no ISSUER_PUBLIC_KEYS → 503 (fail closed)');

const withPs = { ...(await request('self-revoke')), publicSignals: ['1', '2', '3', '4', '5', '6'] };
const rPs = await call('POST', '/admin/self-revoke', withPs);
assert.equal(rPs.statusCode, 400);
assert.match(rPs.json().error, /publicSignals/);
assert.equal(banned(myNf), false);
ok('a self-revoke request that carries publicSignals → 400; nothing revoked');

const hybrid = await call('POST', '/proof/verify/hybrid', { challengeId: 'x', challenge: '00' });
assert.equal(hybrid.statusCode, 501);
ok('/proof/verify/hybrid still answers 501 (Stage 6 integration pending)');

// The honest self-revocation over a real socket; the request body, the response and everything
// printed in this process meanwhile are searched for ms in every encoding.
await ver.listen({ port: 0, host: '127.0.0.1' });
const good = await request('self-revoke');
const body = JSON.stringify(good);
const http = await capture(async () => {
  const r = await fetch(`http://127.0.0.1:${ver.server.address().port}/admin/self-revoke`, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
  return { status: r.status, text: await r.text() };
});
assert.equal(http.error, undefined);
assert.equal(http.result.status, 200, http.result.text);
const res = { json: () => JSON.parse(http.result.text) };
assert.equal(res.json().record.nullifier, myNf, 'the revoked nullifier is the one in the verified proof');
assert.equal(banned(myNf), true);
ok('a fresh self-revoke proof over HTTP → 200, and exactly the prover\'s own nullifier is now in the registry');
const tagIC = gc.mulG1(gc.loadVerifierKey(JSON.parse(readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.json'), 'utf8')), PIN_D1).ICms, ms).toHex(true);
const hits = searchMs([['HTTP request body', body], ['HTTP response', http.result.text], ['process output during the request', http.text]], ms, [['ms·IC_ms', tagIC]]);
assert.deepEqual(hits, [], hits.join('; '));
assert.deepEqual(Object.keys(good).sort(), ['challengeId', 'package']);
ok('the HTTP request body, the response and the process output carry no encoding of ms');

assert.equal((await call('POST', '/admin/self-revoke', good)).statusCode, 401);
ok('replaying the self-revoke request → 401 (challenge consumed)');

console.log('\n=== G-2: success only when the registry write happened ===');
const adminRevoke = (nf) => call('POST', '/admin/revoke', { nullifier: nf, domain: 'bank.example', reason: 't' }, { 'x-admin-key': ADMIN });
const other = toHex(PoseidonHash.deriveNullifier(FieldOperations.randomMasterSecret(), D));
assert.equal((await adminRevoke(other)).statusCode, 200);
assert.equal(banned(other), true);
const bad = await adminRevoke('f'.repeat(64)); // ≥ q: refused before anything is written (G-1a)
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
