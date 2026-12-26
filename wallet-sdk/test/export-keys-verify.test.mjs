/**
 * Phase 1b regression: circuits/scripts/export-keys.js verifies the build before it exports.
 *
 * Before: export-keys copied the zkey and vk to the services first, then only compared the vk
 * hash with the zkey's embedded vk. A proving key with a broken δ1 (privacy) or with tampered
 * query points (not the key of this circuit) was exported, and a failed hash check left the
 * copies behind.
 *
 * Now verifyBuild runs first and throws on: vk/zkey mismatch, a malformed δ1/δ2
 * (assertZkeyWellFormed), a key that snarkjs.zKey.verifyFromR1cs rejects for this r1cs and ptau,
 * or a missing ptau; and, since the 2026-12 port, a verification key that is not BLS12-381.
 * main() copies nothing when it throws. The ptau is the dev-only BLS12-381 one from
 * trusted-setup.js (or PTAU=<path>).
 *
 * Run (needs `npm run build` and circuits/build/*):  node test/export-keys-verify.test.mjs
 */
import { createRequire } from 'module';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'fs';
import { resolve, dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const require = createRequire(import.meta.url);
const pin = require(resolve(SDK, 'dist/vk-pin.js'));
const { verifyBuild } = require(resolve(ROOT, 'circuits/scripts/export-keys.js'));

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const silent = () => {};

const BUILD = resolve(ROOT, 'circuits/build');
const ZKEY = join(BUILD, 'halp-auth_final.zkey');
const PIN = readFileSync(join(BUILD, 'verification_key.sha256'), 'utf8').trim();
const real = new Uint8Array(readFileSync(ZKEY));
const VK = JSON.parse(readFileSync(join(BUILD, 'verification_key.json'), 'utf8'));
const dir = mkdtempSync(join(tmpdir(), 'halp-export-'));
const write = (name, data) => { const f = join(dir, name); writeFileSync(f, data); return f; };

/** Byte range of a zkey section's data. */
function section(data, type) {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 12;
  for (let i = 0; i < dv.getUint32(8, true); i++) {
    const t = dv.getUint32(o, true), size = Number(dv.getBigUint64(o + 4, true));
    if (t === type) return { off: o + 12, size };
    o += 12 + size;
  }
  throw new Error(`no section ${type}`);
}

console.log('\n=== Phase 1b: export-keys verifies the build first ===');
assert.equal(typeof verifyBuild, 'function', 'export-keys exports verifyBuild and does not run main() on require');
const N8Q = new DataView(real.buffer).getUint32(section(real, 2).off, true);
assert.equal(N8Q, 48, 'the build is a BLS12-381 zkey (48-byte base field)');
assert.equal(VK.curve, 'bls12381', 'the build is a BLS12-381 verification key');
const t0 = Date.now();
const built = await verifyBuild({}, silent);
assert.equal(built.hash, PIN);
// A1 (2026-12-26): verifyBuild also reads δ1 twice (vk-pin.readZkeyDeltas and snarkjs zkey export
// json), builds verification_key_with_delta1.json, runs the committed-input key checks on it and
// returns its pin VK_SHA256_D1.
const PIN_D1 = readFileSync(join(BUILD, 'verification_key_with_delta1.sha256'), 'utf8').trim();
assert.equal(built.hashD1, PIN_D1);
assert.deepEqual(built.vkD1, JSON.parse(readFileSync(join(BUILD, 'verification_key_with_delta1.json'), 'utf8')));
assert.equal(pin.vkHash(built.vkD1), PIN_D1);
ok(`the real build verifies (pin, δ well-formed, verifyFromR1cs, δ1 read twice, committed-input key checks) in ${((Date.now() - t0) / 1000).toFixed(1)} s and returns VK_SHA256 and VK_SHA256_D1`);

// δ1 = identity: same vk (δ1 is not in it), so the R-3 check alone exported it.
const d = pin.readZkeyDeltas(real);
const zeroD1 = new Uint8Array(real); zeroD1.fill(0, d.offsets.delta1, d.offsets.delta1 + 2 * N8Q);
const zeroD1File = write('zeroD1.zkey', zeroD1);
assert.equal(await pin.zkeyVkHash(zeroD1File), PIN, 'before: the only export check (vk hash) passes');
await assert.rejects(verifyBuild({ zkey: zeroD1File }, silent), /δ1 is the identity.*refusing to prove/);
ok('δ1 = identity: the old vk-hash check passes it; verifyBuild refuses');

// Swap two points of the A query (section 5): vk and δ unchanged, but not this circuit's key.
const A = section(real, 5);
const n = 2 * N8Q; // G1 affine, 2 × 48 bytes
let i = -1, j = -1;
for (let k = 0; k * n < A.size && j < 0; k++) {
  const p = real.subarray(A.off + k * n, A.off + (k + 1) * n);
  if (p.every((b) => b === 0)) continue;
  if (i < 0) i = k;
  else if (Buffer.compare(Buffer.from(p), Buffer.from(real.subarray(A.off + i * n, A.off + (i + 1) * n))) !== 0) j = k;
}
assert.ok(i >= 0 && j > i, 'two distinct non-zero A points');
const swapped = new Uint8Array(real);
swapped.set(real.subarray(A.off + i * n, A.off + (i + 1) * n), A.off + j * n);
swapped.set(real.subarray(A.off + j * n, A.off + (j + 1) * n), A.off + i * n);
const swappedFile = write('swappedA.zkey', swapped);
assert.equal(await pin.zkeyVkHash(swappedFile), PIN, 'before: the vk hash still matches');
pin.assertZkeyWellFormed(swappedFile); // δ untouched: the well-formedness check alone cannot see this
await assert.rejects(verifyBuild({ zkey: swappedFile }, silent), /verifyFromR1cs failed/);
ok(`A-query points ${i} and ${j} swapped: pin and δ checks pass; verifyFromR1cs refuses`);

await assert.rejects(verifyBuild({ ptau: join(dir, 'missing.ptau') }, silent), /no powers-of-tau file.*refusing to export/);
ok('no ptau file → refuse to export (fail closed)');

const bnVk = write('bn-vk.json', JSON.stringify({ ...VK, curve: 'bn128' }));
await assert.rejects(verifyBuild({ vk: bnVk }, silent), /is a bn128 key, not a BLS12-381/);
ok('a verification key on another curve (bn128) → refuse to export');

const src = readFileSync(resolve(ROOT, 'circuits/scripts/export-keys.js'), 'utf8');
const main = src.slice(src.indexOf('async function main()'));
assert.ok(main.indexOf('verifyBuild()') > 0 && main.indexOf('verifyBuild()') < main.indexOf('copyFile('), 'main verifies before it copies');
ok('main() runs verifyBuild before the first copy, and exits on failure ("Nothing was exported")');

rmSync(dir, { recursive: true, force: true });
console.log(`\n${passed} passed`);
process.exit(0);
