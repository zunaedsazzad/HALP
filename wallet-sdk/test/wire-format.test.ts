/**
 * G-6 regression: no prover secret leaves the wallet.
 *
 * Before the fix AuthPackage had a `blindingFactorHex` field, so JSON.stringify(pkg) carried r,
 * and C_bj − r·H_bj = ms·G_bj gave a static tag that links every login (Phase 1 PoC). Since A1
 * (2026-12-26) there is no C_bj and no r. The analogous secrets are the D-link blinding v (with it,
 * D − v·δ1 = ms·IC_ms is the same kind of static tag), the uncorrected Groth16 C (C − C' = v·G1
 * gives v) and snarkjs's publicSignals (which hold ms). None is a field of AuthPackage; the wire
 * form is built by toWire() from an explicit field list and parsed strictly by parseAuthPackage().
 * test/ms-leak.test.mjs searches everything that leaves the wallet for ms in every encoding.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/wire-format.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as gc from '../src/groth16-committed';
import * as bbs from '../src/bbs-noble';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';
import { issue, loginInput, expectation, openWallet, verifierKey, adversary } from './lib/a1-env';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

async function main() {
  await PoseidonHash.init();
  const wallet = await openWallet();
  const key = verifierKey();
  const X = issue();
  const bank = PoseidonHash.domainHash('bank.example'), shop = PoseidonHash.domainHash('shop.example');
  const bigintJson = (x: unknown) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v.toString(16) : v));

  console.log('\n=== Group 1: v, C and publicSignals are not in the package ===');
  const input = loginInput(X, bank, { revealedIdx: [1] });
  const pkg = await ao.proveAuth(input, wallet);
  assert.deepEqual(Object.keys(pkg).sort(), ['A', 'B', 'Cp', 'D', 'TD', 'challengeId', 'domainHash', 'legA', 'nullifier', 'pseudonym', 'purpose', 'revealedScalars', 'sessionNonce', 'zv']);
  for (const s of [bigintJson(pkg), JSON.stringify(ao.toWire(pkg))]) {
    assert.ok(!/blinding|publicSignals|masterSecret|"C"|"v":\s*"/i.test(s), 'no secret-bearing field name in the serialized package');
  }
  ok('AuthPackage has exactly its public fields; JSON.stringify(pkg) and toWire(pkg) carry no v, C, publicSignals or ms field');

  // What v would allow (with the test adversary choosing v, i.e. as if C or v were sent): a static
  // ms·IC_ms tag across logins. Without v the two D's are unrelated.
  const v1 = FieldOperations.randomScalar(), v2 = FieldOperations.randomScalar();
  const a1 = (await adversary.prove(input, wallet, { v: v1, alsoWithC: true }));
  const a2 = (await adversary.prove(loginInput(X, shop), wallet, { v: v2 }));
  const tag = (p: ao.AuthPackage, v: bigint) => (p.D as unknown as gc.G1Point).subtract(gc.mulG1(key.delta1, v));
  assert.ok(tag(a1.pkg, v1).equals(tag(a2.pkg, v2)), 'sanity: WITH v the tag links two logins at two domains');
  assert.ok(!(a1.pkg.D as unknown as gc.G1Point).equals(a2.pkg.D as unknown as gc.G1Point));
  const C = a1.pkgWithC!.Cp as unknown as gc.G1Point, Cp = a1.pkg.Cp as unknown as gc.G1Point;
  assert.ok(C.subtract(Cp).equals(gc.mulG1(bbs.curve.G1.BASE as unknown as gc.G1Point, v1)), 'C − C\' = v·G1: C would give v');
  ok('what v allows (D − v·δ1 = ms·IC_ms, one tag per holder) and C − C\' = v·G1 (so C gives v): neither is sent');

  console.log('\n=== Group 2: wire round trip ===');
  const wire = JSON.parse(JSON.stringify(ao.toWire(pkg)));
  const parsed = ao.parseAuthPackage(wire);
  assert.equal((await ao.verifyLogin(X.issuerPk, parsed, expectation(input), key)).ok, true);
  assert.deepEqual(ao.toWire(parsed), ao.toWire(pkg));
  ok('toWire → JSON → parseAuthPackage verifies and re-serializes identically');
  const sz = ao.binarySize(wire);
  assert.equal(sz.groth16, 192); assert.equal(sz.link, 128); assert.equal(sz.publics, 160);
  assert.equal(sz.legA, 5 * 48 + 4 * 32 + Object.keys(wire.legA.mHat).length * 32);
  assert.equal(sz.total, sz.legA + 192 + 128 + 160);
  ok(`binary size: Leg A ${sz.legA} + Groth16 192 + D-link 128 + publics 160 = ${sz.total} B`);

  console.log('\n=== Group 3: strict parsing ===');
  const bad = (mutate: (w: any) => void, re: RegExp) => {
    const w = JSON.parse(JSON.stringify(wire));
    mutate(w);
    assert.throws(() => ao.parseAuthPackage(w), re);
  };
  bad((w) => { w.blindingFactorHex = '00'.repeat(32); }, /exactly/);
  bad((w) => { w.publicSignals = ['1', '2', '3', '4', '5', '6']; }, /exactly/);
  bad((w) => { w.masterSecret = '1'; }, /exactly/);
  bad((w) => { w.C = w.Cp; }, /exactly/);
  bad((w) => { w.v = undefined; delete w.v; }, /exactly/);
  bad((w) => { delete w.nullifier; }, /exactly/);
  bad((w) => { w.legA.extra = 1; }, /legA must have exactly/);
  bad((w) => { w.v = 1; }, /version/);
  bad((w) => { w.pseudonym = w.pseudonym.toUpperCase(); }, /lowercase hex/);
  bad((w) => { w.pseudonym = 'ff' + w.pseudonym; }, /64 lowercase hex/);
  bad((w) => { w.legA.eHat = 'f'.repeat(64); }, /below the scalar field order/);
  bad((w) => { w.zv = 'f'.repeat(64); }, /zv is not below the scalar field order/);
  bad((w) => { w.nullifier = (BigInt('0x' + w.nullifier) + FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'); }, /nullifier is not below/);
  bad((w) => { w.legA.Aprime = '00'.repeat(48); }, /G1/);
  bad((w) => { w.D = '80' + '00'.repeat(47); }, /D is not a valid G1 point/); // (0, 2): on the curve, order 3, outside the subgroup
  bad((w) => { w.TD = w.TD.slice(0, -2) + (w.TD.slice(-2) === '00' ? '01' : '00'); }, /TD/);
  bad((w) => { w.Cp = w.Cp.slice(0, -2); }, /Cp must be a 48-byte compressed G1/);
  bad((w) => { w.B = w.A; }, /B must be a 96-byte compressed G2/);
  bad((w) => { w.legA.revealedIdx = [0]; }, /index 0 is ms/);
  bad((w) => { w.revealedScalars = {}; }, /revealedScalars must cover/);
  assert.doesNotThrow(() => ao.parseAuthPackage(JSON.parse(JSON.stringify(wire)))); // control
  // The identity is a valid element of the order-q group, so it PARSES (noble's assertValidity accepts
  // it; verifyHidden refuses A' = 0 itself). A login with D, T_D or C' replaced by the identity is
  // rejected by the checks that follow (D = 0 would open only as (ms, v) = (0, 0)).
  for (const k of ['D', 'TD', 'Cp', 'A'] as const) {
    const w = JSON.parse(JSON.stringify(wire)); w[k] = 'c0' + '00'.repeat(47);
    const r = await ao.verifyLogin(X.issuerPk, ao.parseAuthPackage(w), expectation(input), key);
    assert.equal(r.ok, false, k);
  }
  { const w = JSON.parse(JSON.stringify(wire)); w.B = 'c0' + '00'.repeat(95); assert.equal((await ao.verifyLogin(X.issuerPk, ao.parseAuthPackage(w), expectation(input), key)).reason, 'groth16'); }
  { const w = JSON.parse(JSON.stringify(wire)); w.legA.Aprime = 'c0' + '00'.repeat(47); assert.equal((await ao.verifyLogin(X.issuerPk, ao.parseAuthPackage(w), expectation(input), key)).reason, 'legA'); }
  ok('extra keys (incl. publicSignals, masterSecret, C), missing keys, old version, bad hex, scalars ≥ q, invalid G1/G2 points, truncated C\', revealing ms are refused; identity points parse but the login is rejected');

  console.log(`\n${passed} passed`);
  process.exit(0);
}

main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
