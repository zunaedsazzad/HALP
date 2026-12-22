/**
 * G-5 regression (PoC-style): a captured login cannot be replayed under another challenge.
 *
 * Before the fix (Phase 1 PoC) nothing in the package or the SNARK depended on the verifier's
 * challenge: a captured package + Groth16 proof was accepted under a NEW challenge on another
 * verifier instance or after a restart. Now the challenge record is in the HALP_AUTH_V2
 * transcript and in the SNARK binding value, challenges are consumed first and exactly once,
 * and they are sampled uniformly below q (the BLS12-381 scalar field, the SNARK's field since the
 * 2026-12 port off BN254).
 *
 * Drives the REAL verifier pipeline (auth-checks.verifyLoginRequest: §10 steps 2–6) with the
 * real ChallengeManager, a stub registry serving the real IndexedMerkleTree root, and a real
 * Groth16 proof.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/challenge-binding.test.mjs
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
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { ChallengeManager, sampleChallenge } = vsRequire(resolve(ROOT, 'verifier-service/src/services/challenge-manager.ts'));
const { verifyLoginRequest, NonceReplayGuard, loadTrustedIssuers } = vsRequire(resolve(ROOT, 'verifier-service/src/services/auth-checks.ts'));
const { IndexedMerkleTree } = vsRequire(resolve(ROOT, 'registry-service/src/services/indexed-merkle-tree.ts'));
const Fastify = vsRequire('fastify');

const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm'))) };
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(resolve(ROOT, 'circuits/build/halp-auth_final.zkey'))) };
const vk = JSON.parse(readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key.json'), 'utf8'));
const P = FieldOperations.FIELD_MODULUS;
const hexToDec = (h) => BigInt('0x' + h).toString();
const toHex = (x) => x.toString(16).padStart(64, '0');
async function quiet(fn) { const l = console.log, w = console.warn; console.log = console.warn = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; } }
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();

// ── world: holder, issuer, registry ───────────────────────────────────────────
const ms = FieldOperations.randomMasterSecret();
const { skHex, pkHex } = bi.issuerKeyGen();
const cred = { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:g5', type: ['VerifiableCredential'],
  issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 } };
const { msg, sPrimeHex } = bi.holderCommit(ms);
const { partial } = bi.issuerBlindSign(skHex, msg, cred);
const sig = bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred));
const issuerPk = bbs.ser.g2FromHex(pkHex);
const tree = new IndexedMerkleTree(20); await quiet(() => tree.initialize());
const stub = Fastify({ logger: false });
stub.get('/merkle/root', async () => ({ root: tree.getRoot() }));
await stub.listen({ port: 0, host: '127.0.0.1' });
const REG = `http://127.0.0.1:${stub.server.address().port}`;
const DOMAIN = 'bank.example';
const D = PoseidonHash.domainHash(DOMAIN);

/** A verifier instance: its own challenge store and nonce guard (a restart = a new instance). */
function verifier() {
  const cm = new ChallengeManager(REG);
  const deps = {
    challenges: cm, nonces: new NonceReplayGuard(), issuers: loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: pkHex }), vk,
    domain: DOMAIN, purpose: 'login',
    registryCheck: async (nf, root) => ({ nullifierFresh: !tree.hasNullifier(nf), rootValid: root === tree.getRoot() }),
  };
  return {
    challenge: () => quiet(() => cm.generateChallenge({ domain: DOMAIN })),
    verify: (req, purpose = 'login') => quiet(() => verifyLoginRequest(req, { ...deps, purpose })),
  };
}

/** The honest wallet: proves under the challenge record it was given. */
async function login(ch, purpose = 'login') {
  const ctx = { challengeId: ch.challengeId, challenge: ch.challenge, registryRoot: ch.registryRoot, purpose };
  const sessionNonce = bbs.randScalar() % P;
  const pkg = ao.proveAuth({ context: ctx, issuerPk, sig, ms, scalars: bi.fullScalars(ms, cred), revealedIdx: [1],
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
  return JSON.parse(JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg), proof, publicSignals })); // what goes on the wire
}
/** An attacker re-labels a captured request for another challenge (wire fields only; no secrets). */
const relabel = (req, ch) => ({ ...req, challengeId: ch.challengeId, package: { ...req.package, challengeId: ch.challengeId } });

console.log('\n=== G-5: verifier challenge binding ===');
const V = verifier();
const ch1 = await V.challenge();
const captured = await login(ch1);
const first = await V.verify(captured);
assert.equal(first.ok, true, `honest login: ${first.reason}`);
assert.equal(first.nullifier, toHex(PoseidonHash.deriveNullifier(ms, D)), 'nullifier comes from the verified public signals');
ok('control: the honest login is accepted');

assert.equal((await V.verify(captured)).reason, 'challenge');
ok('the same request again → refused (challenge consumed)');

const ch2 = await V.challenge();
assert.equal((await V.verify({ ...captured, challengeId: ch2.challengeId })).reason, 'challenge-mismatch');
const ch3 = await V.challenge();
const r3 = await V.verify(relabel(captured, ch3));
assert.equal(r3.ok, false);
assert.ok(['snark-challenge', 'replay'].includes(r3.reason), r3.reason);
ok(`captured login re-labelled for a NEW challenge on the same verifier → refused (${r3.reason})`);

// The Phase 1 PoC scenario: another instance / after a restart (fresh challenge store and nonce guard).
const V2 = verifier();
const chR = await V2.challenge();
const rR = await V2.verify(relabel(captured, chR));
assert.equal(rR.ok, false);
assert.equal(rR.reason, 'snark-challenge');
ok('captured login replayed on a restarted / other verifier instance under its fresh challenge → refused (snark-challenge)');

// The challenge is consumed even when the request fails, and before any expensive check.
const ch4 = await V.challenge();
assert.equal((await V.verify({ challengeId: ch4.challengeId, package: { junk: 1 }, proof: {}, publicSignals: [] })).reason, 'package');
assert.equal((await V.verify(await login(ch4))).reason, 'challenge');
ok('a failed attempt burns the challenge; the legitimate answer to it is then refused');

// Purpose is bound: a self-revoke proof is not a login, and vice versa.
const ch5 = await V.challenge();
assert.equal((await V.verify(await login(ch5, 'self-revoke'))).reason, 'purpose');
const ch6 = await V.challenge();
assert.equal((await V.verify(await login(ch6), 'self-revoke')).reason, 'purpose');
ok('a self-revoke proof is refused by the login pipeline and a login proof by the self-revoke pipeline (purpose)');

// Trust store: required, and the request cannot bring its own key.
assert.throws(() => loadTrustedIssuers({}), /ISSUER_PUBLIC_KEYS is not configured/);
assert.throws(() => loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: 'abcd' }), /96-byte/);
ok('ISSUER_PUBLIC_KEYS is required and validated (fail closed)');

console.log('\n=== G-5: challenge sampling ===');
const seq = [Buffer.alloc(32, 0xff), Buffer.from(toHex(P), 'hex'), Buffer.from(toHex(5n), 'hex')];
assert.equal(sampleChallenge(() => Buffer.from(seq.shift())), 5n, 'values ≥ q (after the 255-bit mask) are rejected');
for (let i = 0; i < 3000; i++) assert.ok(sampleChallenge() < P);
const issued = await V.challenge();
assert.match(issued.challenge, /^[0-9a-f]{64}$/);
assert.ok(BigInt('0x' + issued.challenge) < P);
ok('rejection sampling: 3000/3000 below q; issued challenges are valid BLS12-381 scalar-field elements');

await stub.close();
console.log(`\n${passed} passed`);
process.exit(0);
