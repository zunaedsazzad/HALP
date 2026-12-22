/**
 * Revocation is the verifier's ban-list lookup, and nothing else (2026-12-23).
 *
 * The circuit proves that the public nullifier Nf = Poseidon(ms, domainHash) belongs to the
 * certified secret; it does NOT prove that Nf is unbanned. A banned holder can therefore still
 * build a valid proof, and everything rests on the verifier: it must look Nf up, under the one
 * spelling the list is keyed by, and refuse the login whenever it cannot get a clear answer.
 *
 * Drives the REAL verifier pipeline (auth-checks.verifyLoginRequest, default ban check over
 * HTTP) against the REAL registry service (DomainRegistry + routes, signed writes) with real
 * Groth16 proofs.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/ban-check.test.mjs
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
const vk = JSON.parse(readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key.json'), 'utf8'));
const q = FieldOperations.FIELD_MODULUS;
const hexToDec = (h) => BigInt('0x' + h).toString();
const toHex = (x) => x.toString(16).padStart(64, '0');
async function quiet(fn) { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } }
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();

// ── registry service on a local port ──────────────────────────────────────────
const sdkR = regRequire('wallet-sdk');
const { DomainRegistry, setRegistry, domainHashHex } = regRequire(resolve(ROOT, 'registry-service/src/services/domain-registry.ts'));
const key = sdkR.generateRegistryKeyPair();
const registry = await quiet(() => DomainRegistry.open({ verifiers: [{ domain: 'bank.example', publicKey: key.publicKey }] }));
setRegistry(registry);
const DOMAIN = 'bank.example';
const DH = await domainHashHex(DOMAIN);
const D = PoseidonHash.domainHash(DOMAIN);
const reg = regRequire('fastify')({ logger: false });
reg.register(regRequire(resolve(ROOT, 'registry-service/src/routes/nullifier-check.ts')).default, { prefix: '/nullifiers' });
await reg.listen({ port: 0, host: '127.0.0.1' });
process.env.REGISTRY_SERVICE_URL = `http://127.0.0.1:${reg.server.address().port}`; // read when auth-checks loads
const ban = (nf) => quiet(() => registry.register(sdkR.signRegistryWrite(sdkR.registryPrivateKey(key.seed), { domainHash: DH, nullifier: nf, reason: 'test' }, Date.now())));

const { ChallengeManager } = vsRequire(resolve(ROOT, 'verifier-service/src/services/challenge-manager.ts'));
const { verifyLoginRequest, registryBanCheck, NonceReplayGuard, loadTrustedIssuers, REGISTRY_TIMEOUT_MS } =
  vsRequire(resolve(ROOT, 'verifier-service/src/services/auth-checks.ts'));
const Fastify = vsRequire('fastify');

// ── holders ───────────────────────────────────────────────────────────────────
const { skHex, pkHex } = bi.issuerKeyGen();
const issuerPk = bbs.ser.g2FromHex(pkHex);
const cred = { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:ban', type: ['VerifiableCredential'],
  issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 } };
function holder() {
  const ms = FieldOperations.randomMasterSecret();
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sig = bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred));
  return { ms, sig, nf: toHex(PoseidonHash.deriveNullifier(ms, D)) };
}

const cm = new ChallengeManager();
const deps = { challenges: cm, nonces: new NonceReplayGuard(), issuers: loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: pkHex }), vk, domain: DOMAIN, purpose: 'login' };
const newChallenge = () => quiet(() => cm.generateChallenge({ domain: DOMAIN }));
const verify = (req, extra = {}) => quiet(() => verifyLoginRequest(req, { ...deps, ...extra }));

/** The honest wallet. It never asks whether it is banned: nothing in the proof depends on it. */
async function prove(h, ch) {
  const ctx = { challengeId: ch.challengeId, challenge: ch.challenge, purpose: 'login' };
  const sessionNonce = bbs.randScalar() % q;
  const pkg = ao.proveAuth({ context: ctx, issuerPk, sig: h.sig, ms: h.ms, scalars: bi.fullScalars(h.ms, cred), revealedIdx: [],
    domainHash: D, sessionNonce, pseudonym: PoseidonHash.hash3(h.ms, sessionNonce, D), nullifier: PoseidonHash.deriveNullifier(h.ms, D) });
  const lb = ao.snarkLegBInputs(pkg);
  const wt = { type: 'mem' };
  await snarkjs.wtns.calculate({
    pseudonym: hexToDec(lb.pseudonym), nullifier: hexToDec(lb.nullifier), commitmentX: hexToDec(lb.commitmentX), commitmentY: hexToDec(lb.commitmentY),
    challenge: hexToDec(lb.challenge), domainHash: hexToDec(lb.domainHash), sessionNonce: hexToDec(lb.sessionNonce),
    masterSecret: h.ms.toString(), blindingFactor: hexToDec(lb.blindingFactor),
  }, wasm, wt);
  const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wt);
  return JSON.parse(JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg), proof, publicSignals }));
}
const login = async (h) => prove(h, await newChallenge());

console.log('\n=== The ban list is enforced at verification ===');
const alice = holder(), bob = holder();
const first = await verify(await login(alice));
assert.equal(first.ok, true, first.reason);
assert.equal(first.nullifier, alice.nf);
ok('control: an unbanned holder is accepted');

const inFlight = await login(alice);                   // proved before the ban
const bobChallenge = await newChallenge();             // issued before the ban
await ban(alice.nf);
assert.deepEqual(await verify(inFlight), { ok: false, status: 403, reason: 'revoked' });
ok('a ban issued after the challenge and the proof still applies → 403 revoked');

const after = await login(alice);
assert.equal(await snarkjs.groth16.verify(vk, after.publicSignals, after.proof), true, 'the banned holder CAN still build a valid proof');
assert.equal((await verify(after)).reason, 'revoked');
ok('a banned holder\'s new proof is a valid Groth16 proof; the ban list alone refuses it');

assert.equal((await verify(await prove(bob, bobChallenge))).ok, true);
ok("someone else's ban leaves bob's outstanding challenge usable");

console.log('\n=== One spelling per nullifier ===');
{
  const req = await login(alice);
  const iNf = ao.PUBLIC_SIGNAL_ORDER.indexOf('nullifier');
  const aliased = [...req.publicSignals];
  aliased[iNf] = (BigInt(aliased[iNf]) + q).toString();
  const aliasHex = toHex(BigInt('0x' + alice.nf) + q);
  const aliasPkg = { ...req.package, nullifier: aliasHex };
  assert.throws(() => ao.parseAuthPackage(aliasPkg), /nullifier/);
  assert.equal(await quiet(() => snarkjs.groth16.verify(vk, aliased, req.proof)), false);
  assert.throws(() => sdkR.canonicalNullifier(aliasHex), /below q/);
  const r = await verify({ ...req, package: aliasPkg, publicSignals: aliased });
  assert.deepEqual(r, { ok: false, status: 400, reason: 'package' });
  ok('Nf + q (the same field element, absent from the list) is refused by the parser, by groth16.verify, by the registry key and by the pipeline');

  const mixed = await login(alice);
  mixed.publicSignals[iNf] = aliased[iNf];
  assert.equal((await verify(mixed)).reason, 'publicSignals-range');
  ok('an honest package with Nf + q in the public signals only → publicSignals-range');
}

console.log('\n=== No clear answer from the registry → no login ===');
{
  const stub = async (handler) => {
    const s = Fastify({ logger: false });
    s.post('/nullifiers/check', handler);
    await s.listen({ port: 0, host: '127.0.0.1' });
    return { url: `http://127.0.0.1:${s.server.address().port}`, close: () => s.close() };
  };
  const via = (url) => ({ banCheck: (nf, dh) => registryBanCheck(nf, dh, url) });
  const cases = {
    'HTTP 500 with used:false': async (_q, r) => r.status(500).send({ used: false }),
    'not JSON': async (_q, r) => r.type('text/plain').send('oops'),
    'empty object': async () => ({}),
    'used: "false"': async () => ({ used: 'false' }),
    'used: 0': async () => ({ used: 0 }),
    'used: null': async () => ({ used: null }),
    [`slower than ${REGISTRY_TIMEOUT_MS} ms`]: async () => { await new Promise((r) => setTimeout(r, REGISTRY_TIMEOUT_MS + 800)); return { used: false }; },
  };
  const carol = holder(); // not banned: only the registry's answer can refuse carol
  for (const [name, handler] of Object.entries(cases)) {
    const s = await stub(handler);
    assert.deepEqual(await verify(await login(carol), via(s.url)), { ok: false, status: 503, reason: 'registry' }, name);
    await s.close();
  }
  assert.deepEqual(await verify(await login(carol), via('http://127.0.0.1:9')), { ok: false, status: 503, reason: 'registry' });
  ok(`unreachable, slow, HTTP 500, non-JSON, or "used" missing / not a boolean → 503, never accepted (${Object.keys(cases).length + 1} cases)`);

  const good = await stub(async () => ({ used: false }));
  assert.equal((await verify(await login(carol), via(good.url))).ok, true);
  await good.close();
  ok('control: {"used": false} → accepted');
}

await reg.close();
console.log(`\n${passed} passed`);
process.exit(0);
