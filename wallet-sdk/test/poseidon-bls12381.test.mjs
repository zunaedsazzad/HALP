/**
 * Poseidon over the BLS12-381 scalar field: the generated constants are pinned, reproducible,
 * and match the Poseidon authors' own vectors.
 *
 *   1. Both generated files have the pinned SHA-256, and circuits/scripts/gen-poseidon-constants.mjs
 *      --check regenerates them byte-for-byte (its self-checks: the authors' reference generator at
 *      every width t = 2..17, the BN254 circomlibjs control, optimized == plain form).
 *   2. KAT: the authors' x5_255_3 and x5_255_5 permutation vectors (hadeshash@208b5a16
 *      test_vectors.txt) with the constants in src/poseidon-constants-bls12381.ts.
 *   3. KAT: Poseidon([1,2]) and two more hashes over q, as recorded by the migration prototype
 *      (scratch/bls12381-legb-port-2026-12-13/poseidon-params.json).
 *
 * If a pin fails after an intentional change, rerun the generator, review the diff, and update
 * the pin here AND the provenance in docs/implementation-record.md.
 *
 * Run (needs `npm run build`):  node test/poseidon-bls12381.test.mjs
 */
import { createRequire } from 'module';
import { createHash } from 'crypto';
import { execFileSync } from 'child_process';
import { readFileSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { strict as assert } from 'node:assert';
import { poseidon } from '@noble/curves/abstract/poseidon.js';
import { Field } from '@noble/curves/abstract/modular.js';
import { bls12_381 } from '@noble/curves/bls12-381.js';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const K = require(resolve(SDK, 'dist/poseidon-constants-bls12381.js'));

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const hex64 = (x) => '0x' + x.toString(16).padStart(64, '0');

const PINS = {
  'circuits/vendor/circomlib-bls12381/circuits/poseidon_constants.circom': '3ecf75f898444fe5e8930e74b8f8f1ca062b33536c46eff9c1a04ffbb5c3bc63',
  'wallet-sdk/src/poseidon-constants-bls12381.ts': '2eaea1d40b2b9f93e88237b525ce474bad0b010a9b0251a9a51b81c8c5910c92',
};

console.log('\n=== Poseidon / BLS12-381: pinned, reproducible constants ===');
for (const [rel, pin] of Object.entries(PINS)) {
  assert.equal(sha256(readFileSync(resolve(ROOT, rel))), pin, `${rel}: SHA-256 differs from the pin`);
}
ok('both generated files have the pinned SHA-256');
const gen = execFileSync(process.execPath, [resolve(ROOT, 'circuits/scripts/gen-poseidon-constants.mjs'), '--check'], { encoding: 'utf8' });
assert.match(gen, /self-checks passed/);
ok('gen-poseidon-constants.mjs --check regenerates both files byte-for-byte (reference digests t=2..17, BN254 control)');

const Q = bls12_381.fields.Fr.ORDER;
assert.equal(K.POSEIDON_FIELD_MODULUS, Q, 'constants are for the BLS12-381 scalar field');
assert.deepEqual([...K.POSEIDON_WIDTHS], Array.from({ length: 16 }, (_, i) => i + 2));
assert.deepEqual(
  K.POSEIDON_WIDTHS.map((t) => K.POSEIDON_CONSTANTS[t].roundsPartial),
  [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68],
  "R_P is circomlib's table (poseidon.circom:75)",
);
for (const t of K.POSEIDON_WIDTHS) {
  const k = K.POSEIDON_CONSTANTS[t];
  assert.equal(k.t, t);
  assert.equal(k.roundConstants.length, K.POSEIDON_ROUNDS_FULL + k.roundsPartial, `t=${t}: one row per round`);
  assert.ok(k.roundConstants.every((r) => r.length === t && r.every((c) => c >= 0n && c < Q)), `t=${t}: canonical round constants`);
  assert.ok(k.mds.length === t && k.mds.every((r) => r.length === t && r.every((c) => c > 0n && c < Q)), `t=${t}: canonical MDS`);
}
ok('field q, widths t = 2..17, R_F = 8, R_P = circomlib table; every constant canonical in F_q');

// ── KAT 1: the authors' permutation vectors ───────────────────────────────────
const VEC = resolve(SDK, 'test/vectors/hadeshash-208b5a16');
const source = JSON.parse(readFileSync(resolve(VEC, 'SOURCE.json'), 'utf8'));
const tvBytes = readFileSync(resolve(VEC, 'test_vectors.txt'));
assert.equal(sha256(tvBytes), source.files['test_vectors.txt'].sha256, 'test_vectors.txt is byte-identical to the fetched file');
const tv = {};
let name = null, mode = null;
for (const line of tvBytes.toString().split('\n')) {
  const m = line.match(/^# (\S+)/);
  if (m) { name = m[1]; tv[name] = {}; mode = null; continue; }
  if (line === 'Input:' || line === 'Output:') { mode = line.slice(0, -1).toLowerCase(); continue; }
  if (mode && line.startsWith('[')) { tv[name][mode] = [...line.matchAll(/'(0x[0-9a-fA-F]+)'/g)].map((x) => BigInt(x[1])); mode = null; }
}
const Fq = Field(Q);
const perm = (t) => {
  const k = K.POSEIDON_CONSTANTS[t];
  return poseidon({
    Fp: Fq, t, roundsFull: K.POSEIDON_ROUNDS_FULL, roundsPartial: k.roundsPartial, sboxPower: K.POSEIDON_SBOX_POWER,
    mds: k.mds.map((r) => [...r]), roundConstants: k.roundConstants.map((r) => [...r]),
  });
};
for (const [inst, t, rp] of [['x5_255_3', 3, 57], ['x5_255_5', 5, 60]]) {
  const v = tv['poseidonperm_' + inst];
  assert.ok(v && v.input.length === t && v.output.length === t, `${inst}: parsed a ${t}-element vector`);
  assert.equal(K.POSEIDON_CONSTANTS[t].roundsPartial, rp, `${inst}: R_P = ${rp}`);
  assert.deepEqual(perm(t)(v.input).map(hex64), v.output.map(hex64), `${inst}: permutation output`);
  ok(`authors' ${inst} vector: perm([${v.input.join(',')}]) matches all ${t} outputs`);
}

// ── KAT 2: hash values over q (circomlib convention: state [0, ...inputs], output state[0]) ─
const hash = (xs) => perm(xs.length + 1)([0n, ...xs])[0];
const KAT = {
  'Poseidon([1,2])': [[1n, 2n], 0x28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78an],
  'Poseidon([1,2,3])': [[1n, 2n, 3n], 0x5ad8bcfa9754b5bc043cc74dea65ae15e3fdb0c2295970aaacfc116c802d9895n],
  'Poseidon([0,0,0])': [[0n, 0n, 0n], 0x609a34c838e1843f4f36babb91fb42f98460d7e62b430b9cd94b6e641809b0bn],
};
for (const [label, [xs, want]] of Object.entries(KAT)) assert.equal(hash(xs), want, label);
assert.equal(hash([1n, 2n]), tv.poseidonperm_x5_255_3.output[0], 'Poseidon([1,2]) is state[0] of the authors\' x5_255_3 vector');
ok('Poseidon([1,2]) = 0x28ce1942…2a78a, Poseidon([1,2,3]), Poseidon([0,0,0]) over q (prototype KATs)');
assert.notEqual(hash([1n, 2n]), 0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189an);
ok('differs from the BN254 value 0x115cc0f5…189a (the old field is really gone)');

// ── The SDK's PoseidonHash (what wallet, verifier and registry call) gives the same values ─
const { PoseidonHash, poseidonHash, POSEIDON_MAX_INPUTS } = require(resolve(SDK, 'dist/poseidon-hash.js'));
await PoseidonHash.init(); // a no-op since the port, kept for old callers
assert.equal(PoseidonHash.hash2(1n, 2n), KAT['Poseidon([1,2])'][1], 'PoseidonHash.hash2(1,2)');
assert.equal(PoseidonHash.hash3(1n, 2n, 3n), KAT['Poseidon([1,2,3])'][1], 'PoseidonHash.hash3(1,2,3)');
assert.equal(PoseidonHash.hash3(0n, 0n, 0n), KAT['Poseidon([0,0,0])'][1], 'PoseidonHash.hash3(0,0,0): the registry\'s empty leaf');
assert.equal(await PoseidonHash.hash2Async(1n, 2n), KAT['Poseidon([1,2])'][1], 'async variant');
let seed = 0x243f6a8885a308d313198a2e03707344a4093822299f31d0n;
const next = () => (seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 320n)) % Q;
for (let n = 1; n <= POSEIDON_MAX_INPUTS; n++) {
  const xs = Array.from({ length: n }, next);
  assert.equal(PoseidonHash.hashMany(xs), hash(xs), `hashMany with ${n} inputs`);
  assert.equal(poseidonHash(xs), hash(xs), `poseidonHash with ${n} inputs`);
}
assert.equal(POSEIDON_MAX_INPUTS, 16);
assert.equal(PoseidonHash.hashMany([]), 0n, 'an empty list still hashes to 0');
assert.throws(() => poseidonHash([]), /0 inputs/);
assert.throws(() => poseidonHash(Array(17).fill(1n)), /17 inputs/);
assert.equal(PoseidonHash.hash2(-1n, Q + 2n), hash([Q - 1n, 2n]), 'inputs are reduced mod q, negatives included');
assert.equal(PoseidonHash.deriveNullifier(5n, 7n), hash([5n, 7n]) & ((1n << 252n) - 1n), 'nullifier = low 252 bits');
ok(`PoseidonHash / poseidonHash: the KATs, 1..${POSEIDON_MAX_INPUTS} inputs against the reference, input reduction, 252-bit nullifier`);

console.log(`\n${passed} passed`);
process.exit(0);
