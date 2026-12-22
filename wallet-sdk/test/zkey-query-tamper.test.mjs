/**
 * Regression test for G-15: a proving key that passes both key checks but tags the master secret.
 *
 * The VK_SHA256 pin covers the verification key; assertZkeyWellFormed covers δ1 and δ2. Neither
 * covers the proving key's query sections. Replace the L entry of the private wire `masterSecret`
 * (wire 9, entry 0 of zkey section 8) by another valid point (entry 1), so L0' = L0 + E. Every
 * honest proof then has C' = C + ms·E. It fails verification, but anyone can compute
 *     T = e(C', δ2) · e(α1, β2) · e(vk_x, γ2) / e(A, B) = e(E, δ2)^ms
 * from public data: the same holder gets the same T at every domain. Whoever hands a wallet its
 * zkey (a verifier, a download mirror) can link all its logins, without breaking any assumption.
 *
 * Fix: openPinnedProver (vk-pin.ts) verifies every proof under the pinned vk and never returns
 * one that fails. A proof that verifies has C fixed by A, B and the public inputs, and A, B are
 * uniform when δ1, δ2 are well-formed, so it carries nothing about the witness.
 *
 * Asserts:
 *   1. the tampered key passes assertZkeyPinned and assertZkeyWellFormed (the gap);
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
const jj = require(resolve(SDK, 'dist/jubjub-noble.js'));
const { assertZkeyPinned, assertZkeyWellFormed, openPinnedProver, VkPinError } = require(resolve(SDK, 'dist/vk-pin.js'));

const B = resolve(ROOT, 'circuits/build');
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(resolve(B, 'halp-auth_final.zkey'))) };
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(B, 'halp-auth_js/halp-auth.wasm'))) };
const vk = JSON.parse(readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key.json'), 'utf8'));
const PIN = readFileSync(resolve(SDK, 'circuits/verification_key.sha256'), 'utf8').trim().split(/\s+/)[0];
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

// Section 8 holds one L point per private wire, from wire nPublic + 1 on; wire 9 is masterSecret.
assert.ok(/^9,9,\d+,main\.masterSecret$/m.test(sym), 'wire 9 is main.masterSecret');
assert.equal(vk.nPublic, 8);

/** A copy of the honest key with entry `from` of section `type` copied over entry `to`. */
function tampered(type, to, from) {
  const data = new Uint8Array(zkey.data);
  const s = section(data, type);
  data.copyWithin(s.off + to * G1_BYTES, s.off + from * G1_BYTES, s.off + (from + 1) * G1_BYTES);
  return { type: 'mem', data };
}
const tagKey = tampered(8, 0, 1);   // L(masterSecret) := L(blindingFactor)
const hKey = tampered(9, 0, 1);     // an H entry replaced

// Honest witness on the empty registry tree (all-zero siblings = the registry's empty root, G-14).
let root = PoseidonHash.hash3(0n, 0n, 0n);
for (let i = 0; i < 20; i++) root = PoseidonHash.hash2(root, 0n);
async function witness(ms, domain, nonce, r) {
  const dh = PoseidonHash.domainHash(domain);
  const C = jj.toPt(jj.commit(ms, r));
  const s = (x) => x.toString();
  const input = {
    pseudonym: s(PoseidonHash.hash3(ms, nonce, dh)), nullifier: s(PoseidonHash.deriveNullifier(ms, dh)),
    commitmentX: s(C.x), commitmentY: s(C.y), registryRoot: s(root), challenge: '99', domainHash: s(dh),
    sessionNonce: s(nonce), masterSecret: s(ms), blindingFactor: s(r),
    lowNullifier: '0', lowNullifierNextValue: '0', lowNullifierNextIdx: '0',
    merkleSiblings: Array(20).fill('0'), merklePathIndices: Array(20).fill(0),
  };
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate(input, wasm, w);
  return w;
}

// T from public data only: the verifier's vk, the proof and its public signals.
const curve = await buildBls12381();
const g1 = (a) => curve.G1.fromObject(a.map(BigInt));
const g2 = (a) => curve.G2.fromObject(a.map((c) => c.map(BigInt)));
function tag(proof, publicSignals) {
  let vkx = g1(vk.IC[0]);
  publicSignals.forEach((x, i) => { vkx = curve.G1.add(vkx, curve.G1.timesScalar(g1(vk.IC[i + 1]), BigInt(x))); });
  const num = curve.Gt.mul(
    curve.Gt.mul(curve.pairing(g1(proof.pi_c), g2(vk.vk_delta_2)), curve.pairing(g1(vk.vk_alpha_1), g2(vk.vk_beta_2))),
    curve.pairing(vkx, g2(vk.vk_gamma_2)),
  );
  return curve.Gt.div(num, curve.pairing(g1(proof.pi_a), g2(proof.pi_b)));
}

console.log('\n=== G-15 regression: proving key with the pinned vk but tampered query sections ===');

// 1. The gap: both key checks pass.
for (const k of [tagKey, hKey]) {
  await assertZkeyPinned(k, PIN);
  assertZkeyWellFormed(k);
}
ok('tampered keys (L and H sections) pass assertZkeyPinned and assertZkeyWellFormed');

// 2. Positive control: without the self-check the tampered key links one holder's logins.
const msA = 0x0123456789abcdef0123456789abcdefn, msB = 0x0fedcba9876543210fedcba987654321n;
const wA1 = await witness(msA, 'bank.example', 11n, 101n);
const wA2 = await witness(msA, 'shop.example', 22n, 202n);
const wB = await witness(msB, 'bank.example', 33n, 303n);
{
  const honest = await snarkjs.groth16.prove(zkey, wA1);
  assert.equal(await snarkjs.groth16.verify(vk, honest.publicSignals, honest.proof), true);
  assert.ok(curve.Gt.eq(tag(honest.proof, honest.publicSignals), curve.Gt.one), 'honest key: T = 1');
  const bad = [];
  for (const w of [wA1, wA2, wB]) bad.push(await snarkjs.groth16.prove(tagKey, w));
  for (const b of bad) assert.equal(await snarkjs.groth16.verify(vk, b.publicSignals, b.proof), false, 'tampered proofs fail verification');
  const [tA1, tA2, tB] = bad.map((b) => tag(b.proof, b.publicSignals));
  assert.ok(!curve.Gt.eq(tA1, curve.Gt.one), 'T ≠ 1 under the tampered key');
  assert.ok(curve.Gt.eq(tA1, tA2), 'same holder at bank.example and shop.example: same T');
  assert.ok(!curve.Gt.eq(tA1, tB), 'two holders: different T');
}
ok('positive control (raw snarkjs, no self-check): T links holder A across two domains, separates holder B; honest key gives T = 1');

// 3. The fix: the pinned prover never returns such a proof.
for (const [name, k] of [['L', tagKey], ['H', hKey]]) {
  const prover = await openPinnedProver(k, PIN);
  let returned = null, refused = false;
  try { returned = await prover.prove(await witness(msA, 'bank.example', 44n, 404n)); } catch (e) { refused = e instanceof VkPinError; }
  assert.equal(returned, null, `${name}-tampered key: no proof returned`);
  assert.equal(refused, true, `${name}-tampered key: VkPinError`);
}
ok('openPinnedProver refuses both tampered keys with VkPinError and returns no proof');

// 4. Control: the honest key through the same prover.
{
  const prover = await openPinnedProver(zkey, PIN);
  const r = await prover.prove(await witness(msA, 'bank.example', 55n, 505n));
  assert.equal(await snarkjs.groth16.verify(vk, r.publicSignals, r.proof), true);
  assert.ok(r.proveMs > 0 && r.selfVerifyMs > 0);
  ok(`control: honest key → proof returned and verifies (self-check ${r.selfVerifyMs.toFixed(1)} ms)`);
}

console.log(`\n${passed} passed\n`);
process.exit(0);
