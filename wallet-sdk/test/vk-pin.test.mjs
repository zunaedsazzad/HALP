/**
 * R-3 regression: the Groth16 verification key is pinned by hash.
 *
 * Before: the verifier loaded whatever verification_key.json was on disk and the prover used
 * whatever zkey it found — swapping in a key from another (or a backdoored) setup was silent.
 * Now a key that does not match the pinned fingerprint is refused at load (the verifier is not
 * ready and rejects every login; app.ts refuses to start), and the prover refuses such a zkey.
 *
 * A1 (2026-12-26): the verifier's key is verification_key_with_delta1.json (the vk plus δ1, which
 * the committed-input check needs) and its pin is VK_SHA256_D1 = vkHash(vk + vk_delta_1).
 * VK_SHA256 = vkHash(vk) still pins the zkey's embedded vk on the prover side, but it does not
 * cover δ1, so it is no longer accepted as the verifier's pin.
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/vk-pin.test.mjs
 */
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'fs';
import { resolve, join } from 'path';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';
import { snarkjs, ao, vkpin as pin, PoseidonHash, FieldOperations, ROOT, PATHS, mem, readJson, issue, loginInput, expectation, openWallet, verifierService, require } from './lib/a1-fixtures.mjs';

const { vsRequire } = verifierService();
const { SnarkVerifier } = vsRequire(resolve(ROOT, 'verifier-service/src/services/snark-verifier.ts'));

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const quiet = async (fn) => { const l = console.log, w = console.warn, e = console.error; console.log = console.warn = console.error = () => {}; try { return await fn(); } finally { console.log = l; console.warn = w; console.error = e; } };

const VK_PATH = resolve(ROOT, 'verifier-service/circuits/verification_key.json');
const VKD1_PATH = resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.json');
const vk = JSON.parse(readFileSync(VK_PATH, 'utf8'));
const vkD1 = JSON.parse(readFileSync(VKD1_PATH, 'utf8'));
const PIN = readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key.sha256'), 'utf8').trim();
const PIN_D1 = readFileSync(resolve(ROOT, 'verifier-service/circuits/verification_key_with_delta1.sha256'), 'utf8').trim();
const zkey = mem(PATHS.zkey);
const dir = mkdtempSync(join(tmpdir(), 'halp-vk-'));

console.log('\n=== R-3: the fingerprints ===');
assert.equal(pin.vkHash(vk), PIN, 'the published verification_key.sha256 matches the key');
assert.equal(pin.vkHash(vkD1), PIN_D1, 'the published verification_key_with_delta1.sha256 matches the key with δ1');
for (const f of ['wallet-sdk/circuits/verification_key.sha256', 'circuits/build/verification_key.sha256']) {
  assert.equal(readFileSync(resolve(ROOT, f), 'utf8').trim(), PIN, f);
}
for (const f of ['wallet-sdk/circuits/verification_key_with_delta1.sha256', 'circuits/build/verification_key_with_delta1.sha256']) {
  assert.equal(readFileSync(resolve(ROOT, f), 'utf8').trim(), PIN_D1, f);
}
assert.deepEqual(Object.keys(vkD1).filter((k) => !(k in vk)), ['vk_delta_1'], 'the δ1 file is the vk plus vk_delta_1');
const reordered = Object.fromEntries(Object.entries(vkD1).reverse());
assert.equal(pin.vkHash(JSON.parse(JSON.stringify(reordered, null, 7))), PIN_D1, 'key order and whitespace do not matter');
const tampered = JSON.parse(JSON.stringify(vkD1));
tampered.IC[1][0] = (BigInt(tampered.IC[1][0]) + 1n).toString();
assert.notEqual(pin.vkHash(tampered), PIN_D1);
const d1moved = JSON.parse(JSON.stringify(vkD1));
d1moved.vk_delta_1[0] = (BigInt(d1moved.vk_delta_1[0]) + 1n).toString();
assert.notEqual(pin.vkHash(d1moved), PIN_D1, 'VK_SHA256_D1 changes with δ1');
assert.equal(await pin.zkeyVkHash(zkey), PIN, 'the zkey embeds the same verification key');
assert.throws(() => pin.vkHash({ not: 'a key' }), pin.VkPinError);
for (const bad of ['', 'abc', 'g'.repeat(64), PIN + '0']) assert.throws(() => pin.parseVkPin(bad), pin.VkPinError);
assert.equal(pin.parseVkPin(PIN.toUpperCase()), PIN);
ok('canonical SHA-256: VK_SHA256 and VK_SHA256_D1 match the published files and the zkey; change when any coordinate (or δ1) changes');

console.log('\n=== R-3: verifier ===');
// A real login, to show what a swapped key does to verification.
await PoseidonHash.init();
const wallet = await openWallet();
const X = issue();
const input = loginInput(X, PoseidonHash.domainHash('bank.example'));
const pkg = ao.parseAuthPackage(JSON.parse(JSON.stringify(ao.toWire(await ao.proveAuth(input, wallet)))));
const verifyWith = async (sv) => { const k = sv.getCommittedKey(); return k ? (await ao.verifyLogin(X.issuerPk, pkg, expectation(input), k)).ok : false; };

const pinned = await quiet(() => new SnarkVerifier({ vkPath: VKD1_PATH, env: { VK_SHA256_D1: PIN_D1 } }));
assert.equal(pinned.status().ready, true);
assert.equal(await verifyWith(pinned), true);
ok('pinned key: ready, and a real login verifies with getCommittedKey()');

const tamperedPath = join(dir, 'verification_key_with_delta1.json');
writeFileSync(tamperedPath, JSON.stringify(tampered));
const swapped = await quiet(() => new SnarkVerifier({ vkPath: tamperedPath, env: { VK_SHA256_D1: PIN_D1 } }));
assert.equal(swapped.status().ready, false);
assert.match(swapped.status().error, /does not match the pinned VK_SHA256_D1/);
assert.equal(swapped.getCommittedKey(), null);
assert.equal(await verifyWith(swapped), false);
ok('a swapped key file → not ready, no key, every login rejected (before R-3 it was loaded silently)');

const d1Path = join(dir, 'd1-moved.json');
writeFileSync(d1Path, JSON.stringify(d1moved));
const d1Pinned = await quiet(() => new SnarkVerifier({ vkPath: d1Path, env: { VK_SHA256_D1: pin.vkHash(d1moved) } }));
assert.equal(d1Pinned.status().ready, false, 'a key whose δ1 fails the point checks is refused even under its own pin');
assert.equal(d1Pinned.getCommittedKey(), null);
ok('a key with a broken δ1 is refused even when the pin matches it (committed-input key checks)');

const noPin = await quiet(() => new SnarkVerifier({ vkPath: VKD1_PATH, env: {} }));
assert.equal(noPin.status().ready, false);
assert.match(noPin.status().error, /VK_SHA256_D1 is required/);
const oldPin = await quiet(() => new SnarkVerifier({ vkPath: VKD1_PATH, env: { VK_SHA256: PIN } }));
assert.equal(oldPin.status().ready, false);
assert.match(oldPin.status().error, /VK_SHA256 alone is not enough: it does not cover δ1/);
const oldFile = await quiet(() => new SnarkVerifier({ vkPath: VK_PATH, env: { VK_SHA256_D1: PIN } }));
assert.equal(oldFile.status().ready, false, 'the plain vk (no δ1) under its own hash is refused');
assert.equal((await quiet(() => new SnarkVerifier({ vkPath: VKD1_PATH, env: { VK_SHA256_D1: 'nope' } }))).status().ready, false);
assert.equal((await quiet(() => new SnarkVerifier({ vkPath: join(dir, 'missing.json'), env: { VK_SHA256_D1: PIN_D1 } }))).status().ready, false);
const dev = await quiet(() => new SnarkVerifier({ vkPath: VKD1_PATH, env: { NODE_ENV: 'development' } }));
assert.equal(dev.status().ready, true);
assert.equal(dev.status().vkHash, PIN_D1);
ok('no pin, only the old VK_SHA256, the plain vk file, a malformed pin, or no key → not ready (development without a pin trusts the key and prints its hash)');

assert.throws(() => pinned.setVerificationKey(tampered), /not the pinned/);
assert.equal(pinned.status().ready, true);
ok('setVerificationKey refuses an unpinned replacement');

// for the Phase 1b section below: a real witness
const wtns = { type: 'mem' };
await quiet(() => snarkjs.wtns.calculate({
  pseudonym: String(input.pseudonym), nullifier: String(input.nullifier), challenge: '7',
  domainHash: String(input.domainHash), sessionNonce: String(input.sessionNonce), masterSecret: String(X.ms),
}, mem(PATHS.wasm), wtns));

console.log('\n=== R-3: prover ===');
await pin.assertZkeyPinned(zkey, PIN);
await assert.rejects(pin.assertZkeyPinned(zkey, 'f'.repeat(64)), /refusing to prove/);
ok('assertZkeyPinned: the pinned zkey passes, any other pin refuses to prove');

console.log('\n=== Phase 1b: the proving key must be well-formed (privacy without trusting the setup) ===');
// BLS12-381 zkey: base-field elements are n8q = 48 bytes, little-endian Montgomery form (R = 2^384).
const { bls12_381 } = require('@noble/curves/bls12-381.js');
const Q = bls12_381.fields.Fp.ORDER;
const N8Q = 48;
const MONT = (1n << 384n) % Q;
const enc = (x) => { let v = (x * MONT) % Q; const b = new Uint8Array(N8Q); for (let i = 0; i < N8Q; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const patched = (fn) => { const data = new Uint8Array(zkey.data); fn(data); return { type: 'mem', data }; };
const d = pin.readZkeyDeltas(zkey.data);
assert.deepEqual(
  [[d.delta2.x.c0, d.delta2.x.c1], [d.delta2.y.c0, d.delta2.y.c1]].map((r) => r.map(String)),
  vk.vk_delta_2.slice(0, 2), 'the parser reads the same δ2 as the verification key');
assert.ok(bls12_381.G1.Point.fromAffine(d.delta1).is0() === false);
pin.assertZkeyWellFormed(zkey);
pin.assertZkeyWellFormed(resolve(ROOT, 'circuits/build/halp-auth_final.zkey'));
ok('the real zkey: δ1, δ2 parsed (δ2 equals the vk), valid, non-identity, e(δ1,g2) = e(g1,δ2)');

const o1 = d.offsets.delta1, o2 = d.offsets.delta2;
const zeroD1 = patched((b) => b.fill(0, o1, o1 + 2 * N8Q));
const zeroD2 = patched((b) => b.fill(0, o2, o2 + 4 * N8Q));
const twoD1 = patched((b) => { const P = bls12_381.G1.Point.fromAffine(d.delta1).double().toAffine(); b.set(enc(P.x), o1); b.set(enc(P.y), o1 + N8Q); });
const offCurve = patched((b) => b.set(enc(d.delta1.x + 1n), o1));
// The Groth16 header starts n8q(4) ‖ q(48) ‖ n8r(4) ‖ r(32) ‖ nVars, nPublic, domainSize(12) before α1.
const hdr = d.offsets.alpha1 - (4 + N8Q + 4 + 32 + 12);
const bnSized = patched((b) => new DataView(b.buffer).setUint32(hdr, 32, true)); // claims a 32-byte (BN254-sized) base field
assert.throws(() => pin.assertZkeyWellFormed(zeroD1), /δ1 is the identity.*refusing to prove/);
assert.throws(() => pin.assertZkeyWellFormed(zeroD2), /δ2 is the identity.*refusing to prove/);
assert.throws(() => pin.assertZkeyWellFormed(twoD1), /e\(δ1, g2\) ≠ e\(g1, δ2\).*refusing to prove/);
assert.throws(() => pin.assertZkeyWellFormed(offCurve), /not a valid curve point.*refusing to prove/);
assert.throws(() => pin.assertZkeyWellFormed({ type: 'mem', data: new Uint8Array(64) }), pin.VkPinError);
assert.throws(() => pin.assertZkeyWellFormed(bnSized), /zkey is not over BLS12-381/);
ok('δ1 = identity, δ2 = identity, δ1 ≠ δ2 (pairing), δ1 off the curve, not a zkey, not BLS12-381 → all refused');

// Why the hash pin alone is not enough: δ1 is not part of the verification key.
await pin.assertZkeyPinned(zeroD1, PIN);
await pin.assertZkeyPinned(twoD1, PIN);
ok('the VK_SHA256 pin does NOT notice a changed δ1 (δ1 is only in the zkey) — hence this check');

// What a δ1 = identity key does: A loses its r·δ1 mask, so it is a deterministic function of the witness.
const A = async (k) => (await quiet(() => snarkjs.groth16.prove(k, wtns))).proof.pi_a.join();
const [real1, real2, bad1, bad2] = [await A(zkey), await A(zkey), await A(zeroD1), await A(zeroD1)];
assert.notEqual(real1, real2, 'well-formed key: A is re-randomised every proof');
assert.equal(bad1, bad2, 'δ1 = identity: the same witness gives the same A');
ok('with δ1 = identity, two proofs of one witness share A (re-randomisation lost) — the leak the check prevents');

rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed`);
process.exit(0);
