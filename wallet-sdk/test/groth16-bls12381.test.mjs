/**
 * Leg B with the key: Groth16 over BLS12-381 (docs/leg-b-curve-migration.md §3, §6), and since A1
 * (2026-12-26) with ms as a COMMITTED public input (groth16-committed.ts, docs/leg-c-decision.md).
 *
 * circuit-bounds.test.mjs checks the circuit by witness generation alone. This test proves and
 * verifies with circuits/build/halp-auth_final.zkey and verification_key_with_delta1.json:
 *   - the key is a BLS12-381 Groth16 key for this r1cs (vk.curve, n8q = 48, nPublic = 6, pinned
 *     VK_SHA256 and VK_SHA256_D1) and setup-provenance.json says whether it is DEV-ONLY (single
 *     party, trusted-setup.js) or comes from a ceremony;
 *   - honest proofs verify, in the committed form (D = ms·IC_ms + v·δ1, C' = C − v·G1, five revealed
 *     publics) and, as a control, with snarkjs's plain verify (all six publics, ms included);
 *     including a full-size ms and a user whose nullifier H(ms, d) is ≥ 2^254;
 *   - the proof's points are on BLS12-381 (G1 / G2, prime-order subgroup);
 *   - a changed public value fails: nullifier, pseudonym, domainHash, challenge, sessionNonce, and
 *     D for another ms or another v; a value ≥ q is refused rather than reduced.
 *
 * Run (needs `npm run build`, circuits/build/* and the key from circuits/scripts/trusted-setup.js):
 *   node test/groth16-bls12381.test.mjs
 */
import { readFileSync, existsSync } from 'fs';
import { resolve } from 'path';
import { createHash } from 'crypto';
import { strict as assert } from 'node:assert';
import { snarkjs, gc, vkpin as pin, PoseidonHash, FieldOperations, PATHS, PIN_D1, mem, readJson, readPin, verifierKey, require } from './lib/a1-fixtures.mjs';

const { bls12_381 } = require('@noble/curves/bls12-381.js');
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const q = FieldOperations.FIELD_MODULUS;
const Fp = bls12_381.fields.Fp;
const G1 = bls12_381.G1.Point;
const BUILD = resolve(PATHS.zkey, '..');

const vk = readJson(PATHS.vk);
const zkey = mem(PATHS.zkey);
const wasm = mem(PATHS.wasm);
const key = verifierKey();

// Public input order = the circuit's `main {public [...]}` list; the last one is committed.
const PUB = ['pseudonym', 'nullifier', 'challenge', 'domainHash', 'sessionNonce', 'masterSecret'];
assert.deepEqual([...gc.PUBLIC_INPUT_ORDER], PUB);

function inputs(ms, d) {
  const sessionNonce = 0x5e55n;
  const o = { pseudonym: PoseidonHash.hash3(ms, sessionNonce, d), nullifier: PoseidonHash.deriveNullifier(ms, d), challenge: 0xc0ffeen, domainHash: d, sessionNonce, masterSecret: ms };
  return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, String(v)]));
}
async function prove(inp) {
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate(inp, wasm, w);
  return snarkjs.groth16.prove(zkey, w);
}
/** The wallet's committed form of a raw proof, for a blinding v the test picks. */
function committed(proof, inp, v = FieldOperations.randomScalar()) {
  const ms = BigInt(inp.masterSecret);
  const D = gc.mulG1(key.ICms, ms).add(gc.mulG1(key.delta1, v));
  const Cp = gc.g1FromSnark(proof.pi_c).subtract(gc.mulG1(G1.BASE, v));
  return { D, A: gc.g1FromSnark(proof.pi_a), B: gc.g2FromSnark(proof.pi_b), Cp, publics: PUB.slice(0, 5).map((k) => BigInt(inp[k])) };
}
const vc = (c, over = {}) => { const x = { ...c, ...over }; return gc.groth16VerifyCommitted(key, x.publics, x.D, x.A, x.B, x.Cp); };
const quiet = async (f) => { const l = console.log, e = console.error; console.log = console.error = () => {}; try { return await f(); } finally { console.log = l; console.error = e; } };
const verifyPlain = (ps, proof) => quiet(() => snarkjs.groth16.verify(vk, ps, proof));

console.log('\n=== The key: BLS12-381 Groth16 for this circuit ===');
{
  assert.equal(vk.protocol, 'groth16');
  assert.equal(vk.curve, 'bls12381', 'verification_key.json is a BLS12-381 key');
  assert.equal(vk.nPublic, 6);
  const pinHex = readPin(PATHS.pin);
  assert.equal(pin.vkHash(vk), pinHex, 'verification_key.sha256 pins this vk');
  assert.equal(pin.vkHash(readJson(PATHS.vkD1)), PIN_D1, 'verification_key_with_delta1.sha256 pins the vk with δ1');
  await pin.assertZkeyPinned(zkey, pinHex);
  pin.assertZkeyWellFormed(zkey);
  const { offsets } = pin.readZkeyDeltas(zkey.data); // throws unless n8q = 48 and q = BLS12-381 Fp
  assert.equal(offsets.delta2 - offsets.delta1, 2 * 48, 'δ1 is a G1 point of 2 × 48 bytes');
  ok(`vk: groth16 / bls12381 / 6 public inputs (ms committed); zkey embeds it (VK_SHA256 ${pinHex.slice(0, 12)}…, VK_SHA256_D1 ${PIN_D1.slice(0, 12)}…), δ well-formed, n8q = 48`);

  const PROV = resolve(BUILD, 'setup-provenance.json');
  assert.ok(existsSync(PROV), 'trusted-setup.js writes setup-provenance.json next to the key');
  const prov = JSON.parse(readFileSync(PROV, 'utf8'));
  assert.equal(prov.curve, 'bls12381');
  assert.equal(prov.devOnly, true, 'this build key is the dev-only single-party setup — not for production; the R-3 ceremony replaces it');
  assert.equal(prov.r1cs.constraints, 1125);
  assert.equal(prov.zkey.sha256, createHash('sha256').update(zkey.data).digest('hex'), 'provenance names this zkey');
  assert.equal(prov.pins.VK_SHA256, pinHex);
  assert.equal(prov.pins.VK_SHA256_D1, PIN_D1);
  assert.equal(prov.verificationKeyWithDelta1.sha256OfFile, createHash('sha256').update(readFileSync(PATHS.vkD1)).digest('hex'));
  assert.ok(prov.phase2.contributions.every((c) => /DEV-ONLY/.test(c)), 'every contribution is labelled DEV-ONLY');
  ok(`setup-provenance.json: curve bls12381, devOnly = true, 1,125 constraints, names this zkey and both pins, contributions labelled DEV-ONLY — the R-3 ceremony is still to run`);
}

console.log('\n=== Honest proofs verify ===');
let honest;
{
  const d = await PoseidonHash.domainHashAsync('relying-party.example.com');
  const inp = inputs(FieldOperations.randomMasterSecret(), d);
  const t0 = performance.now();
  const { proof, publicSignals } = await prove(inp);
  const ms = performance.now() - t0;
  assert.deepEqual(publicSignals, PUB.map((k) => inp[k]), 'public signals in the circuit order, ms last');
  assert.equal(await verifyPlain(publicSignals, proof), true, 'control: the plain Groth16 equation holds');
  const c = committed(proof, inp);
  assert.equal(await vc(c), true);
  honest = { proof, publicSignals, inp, c };
  ok(`an honest proof verifies in the committed form (D, C', 5 publics) and with snarkjs's plain verify (witness + prove ${ms.toFixed(0)} ms)`);

  for (const [name, P, coords] of [
    ['pi_a', bls12_381.G1.Point, (a) => ({ x: Fp.create(BigInt(a[0])), y: Fp.create(BigInt(a[1])) })],
    ['pi_c', bls12_381.G1.Point, (a) => ({ x: Fp.create(BigInt(a[0])), y: Fp.create(BigInt(a[1])) })],
    ['pi_b', bls12_381.G2.Point, (b) => ({ x: bls12_381.fields.Fp2.fromBigTuple([BigInt(b[0][0]), BigInt(b[0][1])]), y: bls12_381.fields.Fp2.fromBigTuple([BigInt(b[1][0]), BigInt(b[1][1])]) })],
  ]) {
    const pt = P.fromAffine(coords(proof[name]));
    pt.assertValidity(); // on the curve and in the prime-order subgroup
    assert.ok(!pt.is0());
  }
  ok('pi_a, pi_c ∈ BLS12-381 G1 and pi_b ∈ G2 (on the curve, prime-order subgroup, not the identity)');

  let big = 0n; while (big < 1n << 254n) big = FieldOperations.randomMasterSecret();
  const full = inputs(big, d);
  const rf = await prove(full);
  assert.equal(await vc(committed(rf.proof, full)), true);
  ok('a full-size ms (≥ 2^254, < q) proves and verifies (no range check in the circuit)');

  let found = null;
  for (let k = 0n; k < 200n && !found; k++) {
    const dd = PoseidonHash.hash2(k, 0xd0d0n);
    const m = 0xabcdef0123456789n * (k + 1n);
    if (PoseidonHash.hash2(m, dd) >= 1n << 254n) found = { m, dd };
  }
  assert.ok(found, 'a user with H(ms, d) ≥ 2^254');
  const hi = inputs(found.m, found.dd);
  const r = await prove(hi);
  assert.equal(await vc(committed(r.proof, hi)), true);
  ok('a user whose nullifier is ≥ 2^254 proves and verifies');
}

console.log('\n=== A changed public value fails ===');
{
  const { c, inp, proof } = honest;
  for (const k of ['pseudonym', 'nullifier', 'challenge', 'domainHash', 'sessionNonce']) {
    const i = PUB.indexOf(k);
    assert.equal(await vc(c, { publics: c.publics.map((x, j) => (j === i ? (x + 1n) % q : x)) }), false, `${k} + 1 must not verify`);
  }
  ok('nullifier, pseudonym, domainHash, challenge, sessionNonce: each + 1 fails');

  const ms = BigInt(inp.masterSecret);
  const v = FieldOperations.randomScalar();
  const c2 = committed(proof, inp, v);
  assert.equal(await vc(c2, { D: gc.mulG1(key.ICms, (ms + 1n) % q).add(gc.mulG1(key.delta1, v)) }), false, 'D for ms + 1');
  assert.equal(await vc(c2, { D: gc.mulG1(key.ICms, ms).add(gc.mulG1(key.delta1, v + 1n)) }), false, 'D with another v than C\'');
  assert.equal(await vc(c2, { Cp: gc.g1FromSnark(proof.pi_c) }), false, 'C instead of C\'');
  assert.equal(await vc(c2, { D: gc.mulG1(key.ICms, ms) }), false, 'D without its blinding (v·δ1 missing), C\' corrected');
  ok('D for another ms, D and C\' with different v, C instead of C\', D without its blinding: all fail');

  const j = PUB.indexOf('nullifier');
  assert.equal(await vc(c, { publics: c.publics.map((x, k) => (k === j ? x + q : x)) }), false, 'nullifier + q');
  assert.equal(await vc(c, { publics: c.publics.slice(0, 4) }), false, 'four publics');
  assert.equal(await vc(c, { publics: [...c.publics, ms] }), false, 'six publics (ms appended)');
  ok('nullifier + q (an alias ≥ q), or the wrong number of publics (incl. ms appended as a sixth), is not accepted');

  const otherInp = inputs(0x77n, BigInt(inp.domainHash));
  const other = await prove(otherInp);
  const co = committed(other.proof, otherInp);
  assert.equal(await vc(c, { publics: co.publics }), false);
  assert.equal(await vc(co, { publics: c.publics, D: c.D }), false);
  assert.equal(await vc(c, { A: co.A, B: co.B, Cp: co.Cp }), false);
  ok('proofs, D and public values from two sessions do not mix');
}

console.log(`\n${passed} passed`);
process.exit(0);
