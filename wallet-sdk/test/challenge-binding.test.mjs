/**
 * G-5 regression (PoC-style): a captured login cannot be replayed under another challenge.
 *
 * Before the fix (Phase 1 PoC) nothing in the package or the SNARK depended on the verifier's
 * challenge: a captured package + Groth16 proof was accepted under a NEW challenge on another
 * verifier instance or after a restart. Now the challenge record is in the HALP_AUTH_V4
 * transcript (and so in c, which Leg A and the D-link answer, and in the circuit's public
 * `challenge` ch), challenges are consumed first and exactly once, and they are sampled uniformly
 * below q (the BLS12-381 scalar field).
 *
 * A1 (2026-12-26): the request is exactly { challengeId, package }; the verifier rebuilds the
 * Groth16 public inputs itself. A replay under a new challenge now fails at Leg A (the first check
 * that depends on c): reason 'legA', where it was 'snark-challenge' with the old public signals.
 *
 * Drives the REAL verifier pipeline (auth-checks.verifyLoginRequest: §10 steps 2–6) with the
 * real ChallengeManager, an in-memory ban list and a real committed-input Groth16 proof.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/challenge-binding.test.mjs
 */
import { strict as assert } from 'node:assert';
import { ao, PoseidonHash, FieldOperations, Q, issue, openWallet, verifierKey, quiet, toHex, verifierService } from './lib/a1-fixtures.mjs';

const { ChallengeManager, sampleChallenge, verifyLoginRequest, NonceReplayGuard, loadTrustedIssuers } = verifierService();
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
await PoseidonHash.init();

// ── world: holder, issuer, ban list ───────────────────────────────────────────
const X = issue();
const wallet = await openWallet();
const key = verifierKey();
const bans = new Set();
const DOMAIN = 'bank.example';
const D = PoseidonHash.domainHash(DOMAIN);

/** A verifier instance: its own challenge store and nonce guard (a restart = a new instance). */
function verifier() {
  const cm = new ChallengeManager();
  const deps = {
    challenges: cm, nonces: new NonceReplayGuard(), issuers: loadTrustedIssuers({ ISSUER_PUBLIC_KEYS: X.pkHex }), key,
    domain: DOMAIN, purpose: 'login',
    banCheck: async (nf) => ({ banned: bans.has(nf) }),
  };
  return {
    challenge: () => quiet(() => cm.generateChallenge({ domain: DOMAIN })),
    verify: (req, purpose = 'login') => quiet(() => verifyLoginRequest(req, { ...deps, purpose })),
  };
}

/** The honest wallet: proves under the challenge record it was given. */
async function login(ch, purpose = 'login') {
  const ctx = { challengeId: ch.challengeId, challenge: ch.challenge, purpose };
  const sessionNonce = FieldOperations.randomScalar();
  const pkg = await ao.proveAuth({ context: ctx, issuerPk: X.issuerPk, sig: X.sig, ms: X.ms, scalars: X.scalars, revealedIdx: [1],
    domainHash: D, sessionNonce, pseudonym: PoseidonHash.hash3(X.ms, sessionNonce, D), nullifier: PoseidonHash.deriveNullifier(X.ms, D) }, wallet);
  return JSON.parse(JSON.stringify({ challengeId: ch.challengeId, package: ao.toWire(pkg) })); // what goes on the wire
}
/** An attacker re-labels a captured request for another challenge (wire fields only; no secrets). */
const relabel = (req, ch) => ({ ...req, challengeId: ch.challengeId, package: { ...req.package, challengeId: ch.challengeId } });

console.log('\n=== G-5: verifier challenge binding ===');
const V = verifier();
const ch1 = await V.challenge();
const captured = await login(ch1);
const first = await V.verify(captured);
assert.equal(first.ok, true, `honest login: ${first.reason}`);
assert.equal(first.nullifier, toHex(PoseidonHash.deriveNullifier(X.ms, D)), 'nullifier comes from the verified package');
ok('control: the honest login is accepted');

assert.equal((await V.verify(captured)).reason, 'challenge');
ok('the same request again → refused (challenge consumed)');

const ch2 = await V.challenge();
assert.equal((await V.verify({ ...captured, challengeId: ch2.challengeId })).reason, 'challenge-mismatch');
const ch3 = await V.challenge();
const r3 = await V.verify(relabel(captured, ch3));
assert.equal(r3.ok, false);
assert.ok(['legA', 'replay'].includes(r3.reason), r3.reason);
ok(`captured login re-labelled for a NEW challenge on the same verifier → refused (${r3.reason})`);

// The Phase 1 PoC scenario: another instance / after a restart (fresh challenge store and nonce guard).
const V2 = verifier();
const chR = await V2.challenge();
const rR = await V2.verify(relabel(captured, chR));
assert.equal(rR.ok, false);
assert.equal(rR.reason, 'legA');
ok('captured login replayed on a restarted / other verifier instance under its fresh challenge → refused (legA: c changed)');

// The challenge is consumed even when the request fails, and before any expensive check.
const ch4 = await V.challenge();
assert.equal((await V.verify({ challengeId: ch4.challengeId, package: { junk: 1 } })).reason, 'package');
assert.equal((await V.verify(await login(ch4))).reason, 'challenge');
ok('a failed attempt burns the challenge; the legitimate answer to it is then refused');

// A1: the request is exactly { challengeId, package }. snarkjs's publicSignals hold ms, so a request
// that carries them (or a separate `proof`, or any other field) is refused before any check runs.
{
  const chA = await V.challenge();
  const honest = await login(chA);
  const withPs = { ...honest, publicSignals: ['1', '2', '3', '4', '5', '6'] };
  const rPs = await V.verify(withPs);
  assert.equal(rPs.status, 400); assert.equal(rPs.reason, 'publicSignals');
  assert.equal((await V.verify(honest)).reason, 'challenge', 'the refused request burnt the challenge');
  const chB = await V.challenge();
  const rProof = await V.verify({ ...(await login(chB)), proof: {} });
  assert.equal(rProof.status, 400); assert.equal(rProof.reason, 'request');
  const chC = await V.challenge();
  const good = await login(chC);
  const big = { ...good, package: { ...good.package, nullifier: (BigInt('0x' + good.package.nullifier) + Q).toString(16).padStart(64, '0') } };
  const rBig = await V.verify(big);
  assert.equal(rBig.status, 400); assert.equal(rBig.reason, 'package');
  const chD = await V.challenge();
  assert.equal((await V.verify(await login(chD))).ok, true, 'control');
  ok('a request with publicSignals → 400 publicSignals; with an extra proof field → 400 request; a public value ≥ q → 400 package; control accepted');
}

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
const seq = [Buffer.alloc(32, 0xff), Buffer.from(toHex(Q), 'hex'), Buffer.from(toHex(5n), 'hex')];
assert.equal(sampleChallenge(() => Buffer.from(seq.shift())), 5n, 'values ≥ q (after the 255-bit mask) are rejected');
for (let i = 0; i < 3000; i++) assert.ok(sampleChallenge() < Q);
const issued = await V.challenge();
assert.match(issued.challenge, /^[0-9a-f]{64}$/);
assert.ok(BigInt('0x' + issued.challenge) < Q);
ok('rejection sampling: 3000/3000 below q; issued challenges are valid BLS12-381 scalar-field elements');

console.log(`\n${passed} passed`);
process.exit(0);
