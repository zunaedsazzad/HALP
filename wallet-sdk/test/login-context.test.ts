/**
 * G-5 unit tests: every proof is bound to ONE verifier challenge record
 * {challengeId, challenge, purpose}, the pinned issuer key, the pinned Groth16 key and the revealed
 * attributes, through the HALP_AUTH_V4 transcript (c) and the SNARK binding value ch.
 *
 * A1 (2026-12-26): the verifier rebuilds the Groth16 public inputs itself, so the old
 * publicSignals checks ('snark-challenge', 'publicSignals-range') became: ch is recomputed from
 * the verifier's own record; a public value ≥ q cannot be parsed; a proof for another ch fails
 * the Groth16 check.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/login-context.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as gc from '../src/groth16-committed';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';
import { Q, hex, newCtx, issue, loginInput, openWallet, verifierKey, roundTrip, adversary } from './lib/a1-env';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const fieldHex = () => hex(FieldOperations.randomScalar());

async function main() {
  await PoseidonHash.init();
  const wallet = await openWallet();
  const key = verifierKey();
  const ms = FieldOperations.randomMasterSecret();
  const I = issue(ms), other = issue(ms);
  const D = PoseidonHash.domainHash('bank.example');
  const input = (context: unknown, revealedIdx: number[] = [1]) => loginInput(I, D, { ctx: context as ao.LoginContext, revealedIdx });
  const V = (pk: typeof I.issuerPk, p: ao.AuthPackage, e: ao.LoginExpectation) => ao.verifyLogin(pk, p, e, key);

  console.log('\n=== Group 1: no proof without a valid challenge record ===');
  const badCtx: unknown[] = [
    undefined, null, {},
    newCtx({ challenge: hex(Q) }), newCtx({ challenge: hex(Q + 5n) }),
    newCtx({ challenge: 'AB'.repeat(32) }), newCtx({ challenge: 'ab' }),
    newCtx({ challenge: 'f'.repeat(64) }), newCtx({ challengeId: '' }), newCtx({ challengeId: 'a b' }),
    newCtx({ challengeId: 'x'.repeat(129) }), newCtx({ purpose: 'admin' as any }),
  ];
  for (const c of badCtx) await assert.rejects(ao.proveAuth({ ...input(newCtx()), context: c as any }, wallet), ao.LoginContextError, JSON.stringify(c));
  await assert.rejects(ao.proveAuth({ ...input(newCtx()), issuerPk: undefined as any }, wallet), /issuerPk/);
  await assert.rejects(ao.proveAuth(input(newCtx()), undefined as any), /openCommittedProver/);
  ok('missing context, challenge ≥ q or not 64 lowercase hex, bad id or purpose, no issuer key, no opened prover → refused');

  console.log('\n=== Group 2: verifyLogin recomputes the transcript from the VERIFIER\'s record ===');
  const ctx = newCtx();
  const pkg = roundTrip(await ao.proveAuth(input(ctx), wallet));
  const E: ao.LoginExpectation = { ...ctx, domainHash: D };
  assert.equal(pkg.challengeId, ctx.challengeId);
  assert.equal(pkg.purpose, 'login');
  assert.equal((await V(I.issuerPk, pkg, E)).ok, true);
  const cases: [string, ao.LoginExpectation, string][] = [
    ['another challenge value', { ...E, challenge: fieldHex() }, 'legA'],
    ['another challengeId', { ...E, challengeId: 'ch_other' }, 'context'],
    ['another purpose', { ...E, purpose: 'self-revoke' }, 'purpose'],
  ];
  for (const [name, e, reason] of cases) assert.equal((await V(I.issuerPk, pkg, e)).reason, reason, name);
  assert.equal((await V(I.issuerPk, pkg, { ...E, challenge: 'zz' } as ao.LoginExpectation)).reason, 'context');
  assert.equal((await V(I.issuerPk, pkg, { ...ctx } as any)).reason, 'context', 'no domainHash in the expectation');
  assert.equal((await V(other.issuerPk, pkg, E)).ok, false, 'another (unpinned) issuer key');
  ok('challenge, challengeId, purpose and issuer key are all bound');

  // Changing what the package says about itself does not help: the verifier uses its own record.
  assert.equal((await V(I.issuerPk, { ...pkg, challengeId: 'ch_other' }, { ...E, challengeId: 'ch_other' })).reason, 'legA');
  assert.equal((await V(I.issuerPk, { ...pkg, purpose: 'self-revoke' }, { ...E, purpose: 'self-revoke' })).reason, 'legA');
  ok('relabelling a package (challengeId / purpose) breaks the transcript');

  console.log('\n=== Group 3: SNARK binding value ===');
  const ch = ao.snarkChallenge(I.issuerPk, pkg, ctx, key);
  assert.ok(ch < Q);
  assert.notEqual(ao.snarkChallenge(I.issuerPk, pkg, { ...ctx, challenge: fieldHex() }, key), ch);
  assert.notEqual(ao.snarkChallenge(other.issuerPk, pkg, ctx, key), ch);
  assert.notEqual(ao.snarkChallenge(I.issuerPk, pkg, ctx, { ...key, pinD1: 'f'.repeat(64) }), ch, 'the key pin is in the transcript');
  assert.notEqual(ch, ao.fiatShamirChallenge(I.issuerPk, pkg, ctx, key), 'domain-separated from c');
  assert.equal(ao.revealedPublics(I.issuerPk, pkg, ctx, key)[2], ch, 'ch is the circuit\'s public `challenge` (index 2)');
  ok('SNARK challenge ch = SHA-256("HALP_SNARK_BIND_V2" ‖ transcript) mod q; changes with the challenge, the issuer key and the key pin');

  // A Groth16 proof for another ch, with everything else honest (test adversary): rejected.
  const ia = input(newCtx());
  const forged = await adversary.prove(ia, wallet, { circuit: { challenge: FieldOperations.randomScalar() } });
  assert.equal((await V(I.issuerPk, forged.pkg, { ...ia.context, domainHash: D })).reason, 'groth16');
  ok('a circuit proof for another challenge value fails the Groth16 check (the verifier rebuilt ch itself)');

  // Public values ≥ q have no wire encoding; the Groth16 check refuses them too.
  const aliased = JSON.parse(JSON.stringify(ao.toWire(pkg)));
  aliased.nullifier = (BigInt('0x' + aliased.nullifier) + Q).toString(16).padStart(64, '0');
  assert.throws(() => ao.parseAuthPackage(aliased), /nullifier is not below the scalar field order/);
  const pubs = ao.revealedPublics(I.issuerPk, pkg, ctx, key);
  const D_ = pkg.D as unknown as gc.G1Point, A_ = pkg.A as unknown as gc.G1Point, C_ = pkg.Cp as unknown as gc.G1Point;
  assert.equal(await gc.groth16VerifyCommitted(key, pubs, D_, A_, pkg.B as any, C_), true, 'control');
  assert.equal(await gc.groth16VerifyCommitted(key, pubs.map((x, k) => (k === 1 ? x + Q : x)), D_, A_, pkg.B as any, C_), false);
  assert.equal(await gc.groth16VerifyCommitted(key, pubs.slice(0, 4), D_, A_, pkg.B as any, C_), false);
  ok('a nullifier ≥ q is refused by the parser, and groth16VerifyCommitted refuses publics ≥ q or of the wrong count');

  console.log('\n=== Group 4: revealed attributes are in the transcript ===');
  const c2 = newCtx();
  const p3 = await ao.proveAuth(input(c2, [1, 2]), wallet);
  assert.equal((await V(I.issuerPk, p3, { ...c2, domainHash: D })).ok, true);
  const dropped = { ...p3, revealedScalars: { 1: p3.revealedScalars[1] } };
  assert.equal((await V(I.issuerPk, dropped, { ...c2, domainHash: D })).ok, false, 'dropping a revealed attribute');
  ok('changing the revealed set breaks verification');

  console.log(`\n${passed} passed`);
  process.exit(0);
}

main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
