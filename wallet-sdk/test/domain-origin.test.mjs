/**
 * Regression test for G-12: the login domain must come from the verifier's origin and the
 * verifier's own configuration, never from whoever asks.
 *
 * Before the fix (the original PoC is in this file's git history), with the real
 * ChallengeManager and the documented Stage 6 verifier steps:
 *   S1  evil.example named "bank.example" in its challenge and harvested the user's
 *       bank.example nullifier: cross-site linking;
 *   S2  it fed that nullifier to the unauthenticated registry insert (G-1): third-party ban;
 *   S3  a banned user asked the real bank for "BANK.example" / "bank.example." /
 *       "bank.example:443" and got a fresh nullifier each time: the G-11 ban fix bypassed.
 *
 * Now: the wallet proves only for domainFromOrigin(verifierUrl) and refuses a challenge
 * naming anything else (loginDomain); the verifier issues challenges only for its canonical
 * VERIFIER_DOMAIN (verifier-domain.ts) and verifies against Poseidon(VERIFIER_DOMAIN).
 *
 * Uses the SDK, the REAL verifier ChallengeManager + verifier-domain policy and the REAL
 * registry IndexedMerkleTree (through ts-node), and the real circuit and verification key.
 * The HTTP routes are 501 until Stage 6, so the verifier below follows the step list in
 * proof-verification.ts.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/domain-origin.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SDK = resolve(HERE, '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const ao = require(resolve(SDK, 'dist/auth-orchestrator.js'));
const bi = require(resolve(SDK, 'dist/blind-issuance.js'));
const bbs = require(resolve(SDK, 'dist/bbs-noble.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { loginDomain, DomainMismatchError } = require(resolve(SDK, 'dist/domain.js'));

const vsRequire = createRequire(resolve(ROOT, 'verifier-service/package.json'));
vsRequire('ts-node').register({ transpileOnly: true, compilerOptions: { module: 'commonjs' } });
const { ChallengeManager } = vsRequire(resolve(ROOT, 'verifier-service/src/services/challenge-manager.ts'));
const { loadVerifierDomain, checkClientDomain } = vsRequire(resolve(ROOT, 'verifier-service/src/services/verifier-domain.ts'));
const { IndexedMerkleTree } = vsRequire(resolve(ROOT, 'registry-service/src/services/indexed-merkle-tree.ts'));

const WASM = resolve(ROOT, 'circuits/build/halp-auth_js/halp-auth.wasm');
const ZKEY = resolve(ROOT, 'circuits/build/halp-auth_final.zkey');
const VK = resolve(ROOT, 'verifier-service/circuits/verification_key.json');
const vKey = JSON.parse(readFileSync(VK, 'utf8'));
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(WASM)) };
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY)) };

const F_BN = FieldOperations.FIELD_MODULUS;
const hexToDec = (h) => BigInt('0x' + h).toString();
const toHex = (x) => x.toString(16).padStart(64, '0');
async function quiet(fn) {
  const l = console.log, w = console.warn; console.log = console.warn = () => {};
  try { return await fn(); } finally { console.log = l; console.warn = w; }
}
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };

await PoseidonHash.init();
assert.equal(vKey.nPublic, 8, 'expects the G-11 circuit (domainHash public)');

// ── holder ────────────────────────────────────────────────────────────────────
const ms = FieldOperations.randomMasterSecret();
const { skHex, pkHex } = bi.issuerKeyGen();
const cred = {
  '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:g12',
  type: ['VerifiableCredential'], issuer: { id: 'did:example:issuer' },
  validFrom: '2026-06-11T00:00:00Z', credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 },
};
const { msg, sPrimeHex } = bi.holderCommit(ms);
const { partial } = bi.issuerBlindSign(skHex, msg, cred);
const sig = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
const issuerPk = bbs.ser.g2FromHex(pkHex);

// ONE global revocation tree, as in registry-service.
const registry = new IndexedMerkleTree(20);
await quiet(() => registry.initialize());

// The registry's /merkle/root, served from that tree (G-8: no challenge without a real root).
const Fastify = vsRequire('fastify');
const registryStub = Fastify({ logger: false });
registryStub.get('/merkle/root', async () => ({ root: registry.getRoot() }));
await registryStub.listen({ port: 0, host: '127.0.0.1' });
const REGISTRY_URL = `http://127.0.0.1:${registryStub.server.address().port}`;
/** The G-5 context of a challenge record (the wallet builds it from the response; the verifier from its store). */
const ctxOf = (ch) => ({ challengeId: ch.challengeId, challenge: ch.challenge, registryRoot: ch.registryRoot, purpose: 'login' });

// ── an HONEST verifier with the G-12 policy, following proof-verification.ts ───
function makeVerifier(configured) {
  const domain = loadVerifierDomain({ VERIFIER_DOMAIN: configured });
  const cm = new ChallengeManager(REGISTRY_URL);
  return {
    domain,
    /** POST /auth/challenge {domain?}: a client domain is only checked (auth-challenge.ts). */
    async challenge(requested) {
      const d = checkClientDomain(requested, domain);
      if (!d.ok) return { error: d.error };
      return quiet(() => cm.generateChallenge({ domain: d.domain }));
    },
    async verify(req) {
      const d = checkClientDomain(req.domain, domain);
      if (!d.ok) return { ok: false, reason: 'client-domain' };
      const cv = await quiet(() => cm.validateAndConsume(req.challengeId, req.challenge));        // step 2
      if (!cv.valid) return { ok: false, reason: 'challenge' };
      if (cv.challenge.domain !== domain) return { ok: false, reason: 'challenge-domain' };
      const vl = ao.verifyLogin(issuerPk, req.pkg, req.publicSignals, { ...ctxOf(cv.challenge), domainHash: PoseidonHash.domainHash(domain) }); // step 4
      if (!vl.ok) return { ok: false, reason: vl.reason };
      if (!(await snarkjs.groth16.verify(vKey, req.publicSignals, req.proof))) return { ok: false, reason: 'groth16' };
      const iRoot = ao.PUBLIC_SIGNAL_ORDER.indexOf('registryRoot');
      const iNf = ao.PUBLIC_SIGNAL_ORDER.indexOf('nullifier');
      if (BigInt(req.publicSignals[iRoot]) !== BigInt('0x' + registry.getRoot())) return { ok: false, reason: 'root' };
      if (registry.hasNullifier(toHex(BigInt(req.publicSignals[iNf])))) return { ok: false, reason: 'revoked' };
      return { ok: true, nullifier: req.publicSignals[iNf] };
    },
  };
}

/** Prove for a given domainHash (null if the holder is banned there: no witness). */
async function prove(domainHash, ch) {
  const sessionNonce = bbs.randScalar() % F_BN;
  const Nf = PoseidonHash.deriveNullifier(ms, domainHash);
  const pkg = ao.proveAuth({
    context: ctxOf(ch), issuerPk,
    sig: bi.deserializeSig(sig), ms, scalars: bi.fullScalars(ms, cred), revealedIdx: [],
    pseudonym: PoseidonHash.hash3(ms, sessionNonce, domainHash), nullifier: Nf, domainHash, sessionNonce,
  });
  let w;
  try { w = await quiet(() => registry.getNonMembershipProof(toHex(Nf))); } catch { return null; }
  const lb = ao.snarkLegBInputs(pkg);
  const input = {
    pseudonym: hexToDec(lb.pseudonym), nullifier: hexToDec(lb.nullifier),
    commitmentX: hexToDec(lb.commitmentX), commitmentY: hexToDec(lb.commitmentY),
    registryRoot: hexToDec(lb.registryRoot), challenge: hexToDec(lb.challenge),
    domainHash: hexToDec(lb.domainHash), sessionNonce: hexToDec(lb.sessionNonce),
    masterSecret: ms.toString(), blindingFactor: hexToDec(lb.blindingFactor),
    lowNullifier: hexToDec(w.lowNullifier), lowNullifierNextValue: hexToDec(w.lowNullifierNextValue),
    lowNullifierNextIdx: String(w.lowNullifierNextIdx),
    merkleSiblings: w.siblings.map(hexToDec), merklePathIndices: w.pathIndices,
  };
  const wtns = { type: 'mem' };
  await snarkjs.wtns.calculate(input, wasm, wtns);
  const { proof, publicSignals } = await snarkjs.groth16.prove(zkey, wtns);
  return { challengeId: ch.challengeId, challenge: ch.challenge, domain: ch.domain, pkg, proof, publicSignals };
}

/** The HONEST wallet: domain from the verifier's origin; refuses a mismatching challenge. */
async function walletLogin(verifierUrl, ch) {
  const domain = loginDomain(verifierUrl, ch); // throws DomainMismatchError
  return prove(PoseidonHash.domainHash(domain), ch);
}

const BANK = 'https://bank.example';
const EVIL = 'https://evil.example';
const bank = makeVerifier('bank.example');
const evilBackend = makeVerifier('evil.example'); // evil's real verifier for its own domain

console.log('\n=== G-12 regression: login domain from the verifier origin ===');

// Control: the genuine bank login works and yields Nf_bank.
const genuine = await bank.verify(await walletLogin(BANK, await bank.challenge()));
assert.equal(genuine.ok, true, `genuine bank login: ${genuine.reason}`);
const Nf_bank = genuine.nullifier;
ok('control: genuine bank.example login is accepted');

// S1a: evil.example's server answers with a challenge naming bank.example.
{
  const forged = { ...(await evilBackend.challenge()), domain: 'bank.example' };
  await assert.rejects(walletLogin(EVIL, forged), DomainMismatchError);
  ok('S1a: wallet at evil.example REFUSES a challenge naming bank.example (DomainMismatchError)');
}

// S1b: relay. evil forwards a genuine bank challenge to the wallet.
{
  const relayed = await bank.challenge();
  await assert.rejects(walletLogin(EVIL, relayed), DomainMismatchError);
  // ...and with the domain field stripped, the wallet proves for evil.example, which the bank rejects.
  const stripped = { ...(await bank.challenge()), domain: undefined };
  const r = await bank.verify(await walletLogin(EVIL, stripped));
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'domain-transcript');
  ok('S1b: relayed bank challenge refused; with its domain stripped the proof is for evil.example and the bank rejects it');
}

// S1c: the user's honest login AT evil.example gives evil only its own nullifier.
const atEvil = await evilBackend.verify(await walletLogin(EVIL, await evilBackend.challenge()));
assert.equal(atEvil.ok, true, `login at evil: ${atEvil.reason}`);
assert.notEqual(atEvil.nullifier, Nf_bank);
ok('S1c: logging in at evil.example yields Nf_evil ≠ Nf_bank (no cross-site link)');

// S2: evil registers what it has (G-1 still open). The user is NOT banned at the bank.
await quiet(() => registry.addLeaf(toHex(BigInt(atEvil.nullifier))));
const stillIn = await bank.verify(await walletLogin(BANK, await bank.challenge()));
assert.equal(stillIn.ok, true, `bank login after evil's insert: ${stillIn.reason}`);
ok('S2: evil inserting Nf_evil into the registry does not ban the user at bank.example');

// S3: the bank bans the user; the user then tries spelling variants of bank.example.
await quiet(() => registry.addLeaf(toHex(BigInt(Nf_bank))));
assert.equal(await walletLogin(BANK, await bank.challenge()), null, 'banned: no non-membership witness');
let issuedFor = new Set();
for (const v of ['BANK.example', 'bank.example.', 'bank.example:443', 'https://Bank.Example/login']) {
  const ch = await bank.challenge(v);
  assert.ok(!ch.error, `variant ${v} should canonicalize: ${ch.error}`);
  issuedFor.add(ch.domain);
  // An honest wallet gets the canonical domain, hence the banned nullifier: no witness.
  assert.equal(await walletLogin(BANK, ch), null);
  // A malicious prover hashes the raw variant, skipping canonicalization: rejected.
  const raw = PoseidonHash.hashMany(PoseidonHash.domainChunks(v));
  const r = await bank.verify(await prove(raw, await bank.challenge()));
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'domain-transcript');
}
assert.deepEqual([...issuedFor], ['bank.example']);
ok('S3: variants all map to bank.example; the banned user cannot get a fresh nullifier (4/4 rejected)');

for (const v of ['login.bank.example', 'bank.example.evil', 'evil.example', 'bank..example']) {
  const ch = await bank.challenge(v);
  assert.ok(ch.error, `bank must refuse a challenge for ${v}`);
}
ok('the bank refuses challenges for any other domain (400)');

assert.throws(() => loadVerifierDomain({}), /VERIFIER_DOMAIN is required/);
assert.equal(await quiet(() => loadVerifierDomain({ NODE_ENV: 'development' })), 'localhost');
assert.equal(loadVerifierDomain({ VERIFIER_DOMAIN: 'Bank.Example.' }), 'bank.example');
assert.throws(() => loadVerifierDomain({ VERIFIER_DOMAIN: 'bank..example' }), /not a valid domain/);
ok('VERIFIER_DOMAIN: required (dev falls back to localhost), canonicalized, validated');

await registryStub.close();
console.log(`\n${passed} passed`);
process.exit(0);
