/**
 * Regression test for G-15: a proving key that passes both key checks but tags the master secret.
 *
 * The VK_SHA256 pin covers the verification key; VK_SHA256_D1 adds δ1; assertZkeyWellFormed covers
 * δ1 and δ2. None covers the proving key's query sections. Since A1 (2026-12-26) masterSecret is a
 * (committed) public input and has no L entry, so take a private wire that is a function of ms
 * alone: main.nullifierHasher.pEx.ark[0].out[1] = ms + const (wire 11, entry 11 − 7 = 4 of zkey
 * section 8), and replace its L entry by another valid point (entry 5), so L4' = L4 + E. Every
 * honest proof then has C + (ms + const)·E. It fails verification, but anyone can compute
 *     T = e(C', δ2) · e(α1, β2) · e(vk_x + D, γ2) / e(A, B) = e(E, δ2)^(ms + const)
 * from what the website receives (C', D, A, B and the five revealed publics): the same holder gets
 * the same T at every domain. Whoever hands a wallet its zkey (a verifier, a download mirror) can
 * link all its logins, without breaking any assumption.
 *
 * Fix: openPinnedProver (vk-pin.ts) verifies every proof under the pinned vk and never returns
 * one that fails. A proof that verifies has C fixed by A, B and the public inputs, and A, B are
 * uniform when δ1, δ2 are well-formed, so it carries nothing about the witness.
 *
 * Asserts:
 *   1. the tampered key passes assertZkeyPinned, assertZkeyWellFormed and the VK_SHA256_D1 pin (the gap);
 *   2. positive control (no self-check, raw snarkjs): its proofs fail groth16.verify, and T links
 *      one holder across two domains and separates two holders; with the honest key T = 1;
 *   3. openPinnedProver refuses to return a proof made with the tampered key (VkPinError), also
 *      for a key with a tampered H section;
 *   4. control: openPinnedProver with the honest key returns a proof that verifies.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/zkey-query-tamper.test.mjs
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
const { buildBls12381 } = require('ffjavascript');
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const gc = require(resolve(SDK, 'dist/groth16-committed.js'));
const { bls12_381 } = require('@noble/curves/bls12-381.js');
const { assertZkeyPinned, assertZkeyWellFormed, assertVkPinned, readZkeyDeltas, openPinnedProver, VkPinError } = require(resolve(SDK, 'dist/vk-pin.js'));

const B = resolve(ROOT, 'circuits/build');
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(resolve(B, 'halp-auth_final.zkey'))) };
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(B, 'halp-auth_js/halp-auth.wasm'))) };
const vk = JSON.parse(readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key.json'), 'utf8'));
const PIN = readFileSync(resolve(SDK, 'circuits/verification_key.sha256'), 'utf8').trim().split(/\s+/)[0];
const PIN_D1 = readFileSync(resolve(SDK, 'circuits/verification_key_with_delta1.sha256'), 'utf8').trim();
const key = gc.loadVerifierKey(JSON.parse(readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.json'), 'utf8')), PIN_D1);
const sym = readFileSync(resolve(B, 'halp-auth.sym'), 'utf8');

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };

/** Offset and size of one zkey section ([type u32][size u64][data] after a 12-byte header). */
function section(data, type) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 12;
  for (let i = 0, n = dv.getUint32(8, true); i < n; i++) {
    const t = dv.getUint32(o, true), size = Number(dv.getBigUint64(o + 4, true));
    if (t === type) return { off: o + 12, size };
    o += 12 + size;
  }
  throw new Error(`no section ${type}`);
}
const G1_BYTES = 96; // uncompressed BLS12-381 G1 point, 2 × 48 bytes

// Section 8 holds one L point per private wire, from wire nPublic + 1 = 7 on. masterSecret is the
// public wire 6 (no L entry); wire 11 = ms + const is the first private wire that depends on ms alone.
assert.ok(/^6,6,\d+,main\.masterSecret$/m.test(sym), 'wire 6 is main.masterSecret (public)');
assert.ok(/^18,11,\d+,main\.nullifierHasher\.pEx\.ark\[0\]\.out\[1\]$/m.test(sym), 'wire 11 is nullifierHasher.pEx.ark[0].out[1] = ms + const');
assert.equal(vk.nPublic, 6);
const ENTRY = 11 - (vk.nPublic + 1);

/** A copy of the honest key with entry `from` of section `type` copied over entry `to`. */
function tampered(type, to, from) {
  const data = new Uint8Array(zkey.data);
  const s = section(data, type);
  data.copyWithin(s.off + to * G1_BYTES, s.off + from * G1_BYTES, s.off + (from + 1) * G1_BYTES);
  return { type: 'mem', data };
}
const tagKey = tampered(8, ENTRY, ENTRY + 1);   // L(ms + const) := L(next wire)
const hKey = tampered(9, 0, 1);                 // an H entry replaced

// Honest witness.
async function witness(ms, domain, nonce) {
  const dh = PoseidonHash.domainHash(domain);
  const s = (x) => x.toString();
  const input = {
    pseudonym: s(PoseidonHash.hash3(ms, nonce, dh)), nullifier: s(PoseidonHash.deriveNullifier(ms, dh)),
    challenge: '99', domainHash: s(dh), sessionNonce: s(nonce), masterSecret: s(ms),
  };
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate(input, wasm, w);
  return w;
}

// What the website receives: the wallet's committed form (D = ms·IC_ms + v·δ1, C' = C − v·G1) and
// the five revealed publics. ms never appears; T is computed from these alone.
function onTheWire(proof, publicSignals, ms) {
  const v = FieldOperations.randomScalar();
  const D = gc.mulG1(key.ICms, ms).add(gc.mulG1(key.delta1, v));
  const Cp = gc.g1FromSnark(proof.pi_c).subtract(gc.mulG1(bls12_381.G1.Point.BASE, v));
  return { A: proof.pi_a, B: proof.pi_b, Cp: gc.g1ToSnark(Cp), D: gc.g1ToSnark(D), publics: publicSignals.slice(0, 5) };
}
const curve = await buildBls12381();
const g1 = (a) => curve.G1.fromObject(a.map(BigInt));
const g2 = (a) => curve.G2.fromObject(a.map((c) => c.map(BigInt)));
function tag(w) {
  let vkx = g1(vk.IC[0]);
  w.publics.forEach((x, i) => { vkx = curve.G1.add(vkx, curve.G1.timesScalar(g1(vk.IC[i + 1]), BigInt(x))); });
  vkx = curve.G1.add(vkx, g1(w.D));
  const num = curve.Gt.mul(
    curve.Gt.mul(curve.pairing(g1(w.Cp), g2(vk.vk_delta_2)), curve.pairing(g1(vk.vk_alpha_1), g2(vk.vk_beta_2))),
    curve.pairing(vkx, g2(vk.vk_gamma_2)),
  );
  return curve.Gt.div(num, curve.pairing(g1(w.A), g2(w.B)));
}

console.log('\n=== G-15 regression: proving key with the pinned vk but tampered query sections ===');

// 1. The gap: both key checks pass.
for (const k of [tagKey, hKey]) {
  await assertZkeyPinned(k, PIN);
  assertZkeyWellFormed(k);
  assertVkPinned(gc.vkWithDelta1(await snarkjs.zKey.exportVerificationKey(k), readZkeyDeltas(k.data).delta1), PIN_D1);
}
ok('tampered keys (L and H sections) pass assertZkeyPinned, assertZkeyWellFormed and the VK_SHA256_D1 pin');

// 2. Positive control: without the self-check the tampered key links one holder's logins.
const msA = FieldOperations.randomMasterSecret(), msB = FieldOperations.randomMasterSecret();
const wA1 = await witness(msA, 'bank.example', 11n);
const wA2 = await witness(msA, 'shop.example', 22n);
const wB = await witness(msB, 'bank.example', 33n);
{
  const honest = await snarkjs.groth16.prove(zkey, wA1);
  assert.equal(await snarkjs.groth16.verify(vk, honest.publicSignals, honest.proof), true);
  assert.ok(curve.Gt.eq(tag(onTheWire(honest.proof, honest.publicSignals, msA)), curve.Gt.one), 'honest key: T = 1');
  const bad = [];
  for (const [w, m] of [[wA1, msA], [wA2, msA], [wB, msB]]) { const r = await snarkjs.groth16.prove(tagKey, w); bad.push({ ...r, m }); }
  for (const b of bad) assert.equal(await snarkjs.groth16.verify(vk, b.publicSignals, b.proof), false, 'tampered proofs fail verification');
  const [tA1, tA2, tB] = bad.map((b) => tag(onTheWire(b.proof, b.publicSignals, b.m)));
  assert.ok(!curve.Gt.eq(tA1, curve.Gt.one), 'T ≠ 1 under the tampered key');
  assert.ok(curve.Gt.eq(tA1, tA2), 'same holder at bank.example and shop.example: same T');
  assert.ok(!curve.Gt.eq(tA1, tB), 'two holders: different T');
}
ok('positive control (raw snarkjs, no self-check): T, from what the website receives, links holder A across two domains, separates holder B; honest key gives T = 1');

// 3. The fix: the pinned prover never returns such a proof.
for (const [name, k] of [['L', tagKey], ['H', hKey]]) {
  const prover = await openPinnedProver(k, PIN);
  let returned = null, refused = false;
  try { returned = await prover.prove(await witness(msA, 'bank.example', 44n)); } catch (e) { refused = e instanceof VkPinError; }
  assert.equal(returned, null, `${name}-tampered key: no proof returned`);
  assert.equal(refused, true, `${name}-tampered key: VkPinError`);
}
ok('openPinnedProver refuses both tampered keys with VkPinError and returns no proof');

// 4. Control: the honest key through the same prover.
{
  const prover = await openPinnedProver(zkey, PIN);
  const r = await prover.prove(await witness(msA, 'bank.example', 55n));
  assert.equal(await snarkjs.groth16.verify(vk, r.publicSignals, r.proof), true);
  assert.ok(r.proveMs > 0 && r.selfVerifyMs > 0);
  ok(`control: honest key → proof returned and verifies (self-check ${r.selfVerifyMs.toFixed(1)} ms)`);
}

console.log(`\n${passed} passed\n`);
process.exit(0);
