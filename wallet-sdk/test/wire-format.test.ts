/**
 * G-6 regression: the C_bj blinding factor r never leaves the wallet.
 *
 * Before the fix AuthPackage had a `blindingFactorHex` field, so JSON.stringify(pkg) carried r,
 * and C_bj − r·H_bj = ms·G_bj gave a static tag that links every login (Phase 1 PoC). Now r lives
 * in a module-private WeakMap read only by snarkLegBInputs(pkg); the wire form is built by
 * toWire() from an explicit field list and parsed strictly by parseAuthPackage().
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/wire-format.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as bi from '../src/blind-issuance';
import * as bbs from '../src/bbs-noble';
import * as bj from '../src/babyjub-noble';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

async function main() {
  await PoseidonHash.init();
  const ms = FieldOperations.randomMasterSecret();
  const { skHex, pkHex } = bi.issuerKeyGen();
  const cred = {
    '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:g6', type: ['VerifiableCredential'],
    issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z',
    credentialSubject: { id: 'nym:x', name: 'Alice', age: 30 },
  };
  const { msg, sPrimeHex } = bi.holderCommit(ms);
  const { partial } = bi.issuerBlindSign(skHex, msg, cred);
  const sig = bi.deserializeSig(bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred));
  const pk = bbs.ser.g2FromHex(pkHex);
  const CTX: ao.LoginContext = {
    challengeId: 'ch_test', purpose: 'login',
    challenge: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
    registryRoot: (bbs.randScalar() % FieldOperations.FIELD_MODULUS).toString(16).padStart(64, '0'),
  };
  const login = (domain: string, revealedIdx: number[] = []) => {
    const domainHash = PoseidonHash.domainHash(domain);
    const sessionNonce = bbs.randScalar() % FieldOperations.FIELD_MODULUS;
    return ao.proveAuth({
      context: CTX, issuerPk: pk,
      sig, ms, scalars: bi.fullScalars(ms, cred), revealedIdx, domainHash, sessionNonce,
      pseudonym: PoseidonHash.hash3(ms, sessionNonce, domainHash),
      nullifier: PoseidonHash.deriveNullifier(ms, domainHash),
    });
  };
  const bigintJson = (x: unknown) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v.toString(16) : v));

  console.log('\n=== Group 1: r is not in the package ===');
  const pkg = login('bank.example', [1]);
  const r = ao.snarkLegBInputs(pkg).blindingFactor;
  assert.match(r, /^[0-9a-f]{64}$/);
  assert.ok(!('blindingFactorHex' in pkg), 'no blindingFactorHex field');
  for (const s of [bigintJson(pkg), JSON.stringify(ao.toWire(pkg))]) {
    assert.ok(!s.includes(r), 'r must not appear in the serialized package');
    assert.ok(!/blinding/i.test(s), 'no blinding field name in the serialized package');
  }
  ok('JSON.stringify(pkg) and toWire(pkg) never contain r');

  // The attack the field enabled: a static ms·G_bj tag across logins. Without r it is gone.
  const other = login('shop.example');
  const rOther = ao.snarkLegBInputs(other).blindingFactor;
  const tag = (p: ao.AuthPackage, rh: string) =>
    bj.fromPt({ x: BigInt('0x' + p.commitmentX), y: BigInt('0x' + p.commitmentY) }).subtract(bj.mul(bj.H_BJ, BigInt('0x' + rh)));
  assert.ok(tag(pkg, r).equals(tag(other, rOther)), 'sanity: WITH r the tag links the two logins');
  assert.ok(!bj.fromPt({ x: BigInt('0x' + pkg.commitmentX), y: BigInt('0x' + pkg.commitmentY) })
    .equals(bj.fromPt({ x: BigInt('0x' + other.commitmentX), y: BigInt('0x' + other.commitmentY) })));
  ok('what the field allowed (C_bj − r·H = ms·G_bj, one tag per holder) needs r, which is no longer sent');

  console.log('\n=== Group 2: wire round trip ===');
  const wire = JSON.parse(JSON.stringify(ao.toWire(pkg)));
  const parsed = ao.parseAuthPackage(wire);
  assert.equal(ao.verifyAuth(pk, parsed, CTX, { commitmentX: parsed.commitmentX, commitmentY: parsed.commitmentY }).ok, true);
  assert.deepEqual(ao.toWire(parsed), ao.toWire(pkg));
  ok('toWire → JSON → parseAuthPackage verifies and re-serializes identically');

  assert.throws(() => ao.snarkLegBInputs(parsed), /no prover secrets/);
  assert.throws(() => ao.snarkLegBInputs({ ...pkg }), /no prover secrets/);
  ok('a parsed or copied package cannot produce SNARK inputs (r stays with the original object)');

  console.log('\n=== Group 3: strict parsing ===');
  const bad = (mutate: (w: any) => void, re: RegExp) => {
    const w = JSON.parse(JSON.stringify(wire));
    mutate(w);
    assert.throws(() => ao.parseAuthPackage(w), re);
  };
  bad((w) => { w.blindingFactorHex = r; }, /exactly/);
  bad((w) => { delete w.nullifier; }, /exactly/);
  bad((w) => { w.legA.extra = 1; }, /legA must have exactly/);
  bad((w) => { w.v = 2; }, /version/);
  bad((w) => { w.pseudonym = w.pseudonym.toUpperCase(); }, /lowercase hex/);
  bad((w) => { w.pseudonym = 'ff' + w.pseudonym; }, /64 lowercase hex/);
  bad((w) => { w.legA.eHat = 'f'.repeat(64); }, /below the scalar field order/);
  bad((w) => { w.legA.Aprime = '00'.repeat(48); }, /G1/);
  bad((w) => { w.legA.revealedIdx = [0]; }, /index 0 is ms/);
  bad((w) => { w.revealedScalars = {}; }, /revealedScalars must cover/);
  bad((w) => { w.legC = w.legC.slice(0, -2); }, /legC/);
  assert.doesNotThrow(() => ao.parseAuthPackage(JSON.parse(JSON.stringify(wire)))); // control
  ok('extra / missing keys, bad hex, out-of-range scalars, invalid points, revealing ms, truncated Leg C are refused');

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
