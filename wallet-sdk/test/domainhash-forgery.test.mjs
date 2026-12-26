/**
 * Regression test for G-11: ban bypass through a prover-chosen domainHash.
 *
 * Before the fix, halp-auth.circom took `domainHash` as a PRIVATE input, so a banned holder
 * could feed it d_fake ≠ d_real, get a nullifier that is not in the revocation tree, and
 * pass every check while Legs A + C carried d_real in their Fiat–Shamir transcript. The
 * original PoC (3/3 forged logins accepted) is preserved in this test's git history.
 *
 * Now `domainHash` is a public input. Since A1 (2026-12-26) the verifier rebuilds the Groth16
 * public inputs from the package, so the package's domainHash is the ONE value used by the
 * transcript and by the circuit check, and verifyLogin pins it to the verifier's own
 * PoseidonHash.domainHash(domain).
 *
 * This test uses an in-memory ban list and the verifier's copy of the key, and asserts:
 *   1. control: an un-banned holder's honest login is ACCEPTED;
 *   2. after the ban, the honest login is a valid proof that the ban list REJECTS;
 *   3. forgery A (circuit d_fake, transcript d_real) is REJECTED  (reason groth16; was domain-snark);
 *   4. forgery B (circuit d_fake, transcript d_fake) is REJECTED  (reason domain; was domain-transcript);
 *      in both, the Groth16 proof is a valid proof for d_fake (checked with d_fake in the publics),
 *      so it is the domain binding that stops them.
 * Forgery A needs a prover that builds the circuit for another value than its transcript: the
 * test-only adversary (test/lib/adversary.cjs); the SDK's proveAuth cannot do it.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/domainhash-forgery.test.mjs
 */
import { readFileSync } from 'fs';
import { resolve } from 'path';
import { strict as assert } from 'node:assert';
import { ao, gc, PoseidonHash, FieldOperations, ROOT, issue, openWallet, adversary, toHex, newContext } from './lib/a1-fixtures.mjs';

const VK = resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.json'); // the verifier's copy
const PIN = readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.sha256'), 'utf8').trim();
const F_Q = FieldOperations.FIELD_MODULUS;

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };

await PoseidonHash.init();
const DOMAIN = 'relying-party.example.com';
const d_real = PoseidonHash.domainHash(DOMAIN); // the verifier computes this from its own domain
const vKey = JSON.parse(readFileSync(VK, 'utf8'));
const key = gc.loadVerifierKey(vKey, PIN);
const wallet = await openWallet();
assert.equal(vKey.nPublic, 6, 'circuit has 6 public inputs (ms committed)');

// ── holder + credential ──────────────────────────────────────────────────────
const X = issue();
const ms = X.ms;
const pinnedPk = X.issuerPk; // verifier's trust store

const bans = new Set([0, 1, 2].map(() => toHex(FieldOperations.randomScalar()))); // other banned users

/** One login: transcript (and wire) with `transcriptDomain`, Groth16 with `circuitDomain`. */
async function login(circuitDomain, transcriptDomain) {
  const sessionNonce = FieldOperations.randomScalar();
  const P = PoseidonHash.hash3(ms, sessionNonce, circuitDomain);
  const Nf = PoseidonHash.deriveNullifier(ms, circuitDomain);
  const ctx = newContext();
  const input = {
    context: ctx, issuerPk: pinnedPk, sig: X.sig, ms, scalars: X.scalars, revealedIdx: [1],
    pseudonym: P, nullifier: Nf, domainHash: transcriptDomain, sessionNonce,
  };
  const pkg = circuitDomain === transcriptDomain
    ? await ao.proveAuth(input, wallet)                                                  // the SDK prover
    : (await adversary.prove(input, wallet, { circuit: { domainHash: circuitDomain } })).pkg; // test-only
  const parsed = ao.parseAuthPackage(JSON.parse(JSON.stringify(ao.toWire(pkg))));
  // Is the Groth16 proof valid at all? Check it for the domain it was really proven for.
  const pubs = ao.revealedPublics(pinnedPk, parsed, ctx, key);
  pubs[3] = circuitDomain;
  const groth16 = await gc.groth16VerifyCommitted(key, pubs, parsed.D, parsed.A, parsed.B, parsed.Cp);
  const vl = await ao.verifyLogin(pinnedPk, parsed, { ...ctx, domainHash: d_real }, key); // d_real: verifier's own domain
  const notRevoked = !bans.has(parsed.nullifier);
  return { groth16, vl, accepted: vl.ok && notRevoked };
}

console.log('\n=== G-11 regression: prover-chosen domainHash ===');

// 1. control: before the ban the honest login (real registry witness) is accepted.
{
  const r = await login(d_real, d_real);
  assert.equal(r.groth16, true, 'honest groth16');
  assert.equal(r.vl.ok, true, `honest verifyLogin: ${r.vl.reason}`);
  assert.equal(r.accepted, true);
  ok('control: honest login is ACCEPTED');
}

// 2. ban.
const Nf_real = PoseidonHash.deriveNullifier(ms, d_real);
bans.add(toHex(Nf_real));
{
  const r = await login(d_real, d_real);
  assert.deepEqual([r.groth16, r.vl.ok, r.accepted], [true, true, false]);
  ok('after the ban the honest login is a valid proof that the ban list REJECTS');
}

// 3 + 4. forgeries.
for (let i = 1; i <= 3; i++) {
  const d_fake = (d_real + BigInt(i)) % F_Q;
  const a = await login(d_fake, d_real);
  assert.equal(a.groth16, true, 'forged proof is a valid Groth16 proof for d_fake (the circuit cannot know the domain)');
  assert.equal(a.accepted, false, `forgery A #${i} must be rejected`);
  assert.equal(a.vl.reason, 'groth16');
  const b = await login(d_fake, d_fake);
  assert.equal(b.groth16, true);
  assert.equal(b.accepted, false, `forgery B #${i} must be rejected`);
  assert.equal(b.vl.reason, 'domain');
}
ok('3/3 forgeries with circuit d_fake, transcript d_real → REJECTED (groth16: the verifier rebuilds the publics with d_real)');
ok('3/3 forgeries with circuit d_fake, transcript d_fake → REJECTED (domain)');

console.log(`\n${passed} passed`);
process.exit(0);
