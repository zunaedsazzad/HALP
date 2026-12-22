/**
 * Leg B with the key: Groth16 over BLS12-381 (docs/leg-b-curve-migration.md §3, §6).
 *
 * circuit-bounds.test.mjs checks the circuit by witness generation alone. This test proves and
 * verifies with circuits/build/halp-auth_final.zkey and verification_key.json:
 *   - the key is a BLS12-381 Groth16 key for this r1cs (vk.curve, n8q = 48, nPublic = 8, pinned
 *     VK_SHA256) and setup-provenance.json says whether it is DEV-ONLY (single party, trusted-setup.js)
 *     or comes from a ceremony;
 *   - honest proofs verify, including a user whose raw nullifier hash H(ms, d) is ≥ 2^254 (the users
 *     circomlib's stock 254-bit Num2Bits_strict rejects) — the port's new case, now through the prover;
 *   - the proof's points are on BLS12-381 (G1 / G2, prime-order subgroup);
 *   - a changed public signal fails: nullifier, pseudonym, domainHash, challenge, registryRoot,
 *     commitment; and a signal ≥ q is refused rather than reduced.
 *
 * Run (needs `npm run build`, circuits/build/* and the key from circuits/scripts/trusted-setup.js):
 *   node test/groth16-bls12381.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import * as snarkjs from 'snarkjs';
import { bls12_381 } from '@noble/curves/bls12-381.js';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const BUILD = resolve(ROOT, 'circuits/build');
const require = createRequire(import.meta.url);
const jj = require(resolve(SDK, 'dist/jubjub-noble.js'));
const { PoseidonHash } = require(resolve(SDK, 'dist/poseidon-hash.js'));
const { FieldOperations } = require(resolve(SDK, 'dist/crypto-utils.js'));
const pin = require(resolve(SDK, 'dist/vk-pin.js'));

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const q = FieldOperations.FIELD_MODULUS;
const Fp = bls12_381.fields.Fp;

const ZKEY = resolve(BUILD, 'halp-auth_final.zkey');
const vk = JSON.parse(readFileSync(resolve(BUILD, 'verification_key.json'), 'utf8'));
const zkey = { type: 'mem', data: new Uint8Array(readFileSync(ZKEY)) };
const wasm = { type: 'mem', data: new Uint8Array(readFileSync(resolve(BUILD, 'halp-auth_js/halp-auth.wasm'))) };

// Public signal order = the circuit's `main {public [...]}` list.
const PUB = ['pseudonym', 'nullifier', 'commitmentX', 'commitmentY', 'registryRoot', 'challenge', 'domainHash', 'sessionNonce'];

let root = PoseidonHash.hash3(0n, 0n, 0n);
for (let i = 0; i < 20; i++) root = PoseidonHash.hash2(root, 0n);

function inputs(ms, d, r = 987654321n) {
  const C = jj.toPt(jj.commit(ms, r));
  const sessionNonce = 0x5e55n;
  const o = {
    pseudonym: PoseidonHash.hash3(ms, sessionNonce, d), nullifier: PoseidonHash.deriveNullifier(ms, d),
    commitmentX: C.x, commitmentY: C.y, registryRoot: root, challenge: 0xc0ffeen, domainHash: d, sessionNonce,
    masterSecret: ms, blindingFactor: r,
    lowNullifier: 0n, lowNullifierNextValue: 0n, lowNullifierNextIdx: 0n,
    merkleSiblings: Array(20).fill(0n), merklePathIndices: Array(20).fill(0n),
  };
  return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Array.isArray(v) ? v.map(String) : String(v)]));
}
async function prove(inp) {
  const w = { type: 'mem' };
  await snarkjs.wtns.calculate(inp, wasm, w);
  return snarkjs.groth16.prove(zkey, w);
}
const quiet = async (f) => { const l = console.log, e = console.error; console.log = console.error = () => {}; try { return await f(); } finally { console.log = l; console.error = e; } };
const verify = (ps, proof) => quiet(() => snarkjs.groth16.verify(vk, ps, proof));

console.log('\n=== The key: BLS12-381 Groth16 for this circuit ===');
{
  assert.equal(vk.protocol, 'groth16');
  assert.equal(vk.curve, 'bls12381', 'verification_key.json is a BLS12-381 key');
  assert.equal(vk.nPublic, 8);
  const PINF = resolve(BUILD, 'verification_key.sha256');
  const pinHex = readFileSync(PINF, 'utf8').trim();
  assert.equal(pin.vkHash(vk), pinHex, 'verification_key.sha256 pins this vk');
  await pin.assertZkeyPinned(zkey, pinHex);
  pin.assertZkeyWellFormed(zkey);
  const { offsets } = pin.readZkeyDeltas(zkey.data); // throws unless n8q = 48 and q = BLS12-381 Fp
  assert.equal(offsets.delta2 - offsets.delta1, 2 * 48, 'δ1 is a G1 point of 2 × 48 bytes');
  ok(`vk: groth16 / bls12381 / 8 public signals; zkey embeds it (VK_SHA256 ${pinHex.slice(0, 12)}…), δ well-formed, n8q = 48`);

  const PROV = resolve(BUILD, 'setup-provenance.json');
  assert.ok(existsSync(PROV), 'trusted-setup.js writes setup-provenance.json next to the key');
  const prov = JSON.parse(readFileSync(PROV, 'utf8'));
  assert.equal(prov.curve, 'bls12381');
  assert.equal(prov.devOnly, true, 'this build key is the dev-only single-party setup — not for production; the R-3 ceremony replaces it');
  assert.equal(prov.r1cs.constraints, 19837);
  assert.equal(prov.zkey.sha256, (await import('crypto')).createHash('sha256').update(zkey.data).digest('hex'), 'provenance names this zkey');
  assert.ok(prov.phase2.contributions.every((c) => /DEV-ONLY/.test(c)), 'every contribution is labelled DEV-ONLY');
  ok(`setup-provenance.json: curve bls12381, devOnly = true, names this zkey, phase 1 power ${prov.phase1.power}, contributions labelled DEV-ONLY — the R-3 ceremony is still to run`);
}

console.log('\n=== Honest proofs verify ===');
let honest;
{
  const d = await PoseidonHash.domainHashAsync('relying-party.example.com');
  const inp = inputs(0x1234567890abcdef1234567890abcdefn, d);
  const t0 = performance.now();
  const { proof, publicSignals } = await prove(inp);
  const ms = performance.now() - t0;
  assert.deepEqual(publicSignals, PUB.map((k) => inp[k]), 'public signals in the circuit order');
  assert.equal(await verify(publicSignals, proof), true);
  honest = { proof, publicSignals, inp };
  ok(`an honest login proof verifies (witness + prove ${ms.toFixed(0)} ms)`);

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

  // A user whose raw hash is ≥ 2^254: the masked nullifier keeps bit 252..253 out, but the circuit
  // must decompose the full hash first (Num2Bits_strict over 255 bits).
  let found = null;
  for (let k = 0n; k < 200n && !found; k++) {
    const dd = PoseidonHash.hash2(k, 0xd0d0n);
    const m = 0xabcdef0123456789n * (k + 1n);
    if (PoseidonHash.hash2(m, dd) >= 1n << 254n) found = { m, dd };
  }
  assert.ok(found, 'a user with H(ms, d) ≥ 2^254');
  const hi = inputs(found.m, found.dd);
  const r = await prove(hi);
  assert.equal(await verify(r.publicSignals, r.proof), true);
  ok('a user whose raw nullifier hash is ≥ 2^254 proves and verifies');
}

console.log('\n=== A changed public signal fails ===');
{
  const { proof, publicSignals } = honest;
  for (const k of ['nullifier', 'pseudonym', 'domainHash', 'challenge', 'registryRoot', 'commitmentX', 'sessionNonce']) {
    const ps = [...publicSignals];
    const i = PUB.indexOf(k);
    ps[i] = ((BigInt(ps[i]) + 1n) % q).toString();
    assert.equal(await verify(ps, proof), false, `${k} + 1 must not verify`);
  }
  ok('nullifier, pseudonym, domainHash, challenge, registryRoot, commitmentX, sessionNonce: each + 1 fails');

  // The nullifier the stock circuit would have produced for this user: H mod 2^252 is what we
  // publish; the BN254-era value (another field, another hash) must not verify either.
  const ps = [...publicSignals];
  ps[PUB.indexOf('nullifier')] = (BigInt(ps[PUB.indexOf('nullifier')]) | (1n << 252n)).toString();
  assert.equal(await verify(ps, proof), false);
  ok('a nullifier with bit 252 set (unmasked) fails');

  // Signals are field elements: x + q is not the same signal. snarkjs rejects (or fails to verify)
  // a public signal ≥ q; either way the proof must not be accepted for it.
  const alias = [...publicSignals];
  const j = PUB.indexOf('nullifier');
  alias[j] = (BigInt(alias[j]) + q).toString();
  let accepted = false;
  try { accepted = await verify(alias, proof); } catch { accepted = false; }
  assert.equal(accepted, false, 'nullifier + q must not verify');
  ok('nullifier + q (an alias ≥ q) is not accepted');

  // Another honest proof's signals do not ride along with this proof.
  const other = await prove(inputs(0x77n, BigInt(honest.inp.domainHash)));
  assert.equal(await verify(other.publicSignals, proof), false);
  assert.equal(await verify(publicSignals, other.proof), false);
  ok('proofs and public signals from two sessions do not mix');
}

console.log(`\n${passed} passed`);
process.exit(0);
