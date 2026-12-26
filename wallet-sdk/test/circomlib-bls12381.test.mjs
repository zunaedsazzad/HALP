/**
 * The vendored BLS12-381 circomlib fork (circuits/vendor/circomlib-bls12381) at the template level.
 * Small circuits are compiled here with --prime bls12381 into a temp dir; nothing is cached.
 *
 *   Num2Bits_strict   the fork decomposes every field element (boundaries and random values).
 *                     Control: stock circomlib 2.0.5 compiles on BLS12-381 WITHOUT a warning and then
 *                     rejects ≈ 55% of field elements (every x ≥ 2^254, and x > q − 1 − 2^254 through
 *                     its truncated AliasCheck constant).
 *   Bits2Num_strict   canonical 255-bit strings accepted; x + q aliases and 2^255 − 1 rejected.
 *   CompConstant(ct)  out == (x > ct) for 255-bit strings around several constants (the 128-chunk port).
 *   BabyAdd/BabyCheck Jubjub's (a, d): G_J + H_J matches noble's jubjub; a Baby JubJub point fails BabyCheck.
 *                     (Not used by the A1 login circuit; the fork still ships them.)
 *
 * Run (needs `npm run build` and circom on PATH):  node test/circomlib-bls12381.test.mjs
 */
import { createRequire } from 'module';
import { spawnSync } from 'child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { join, resolve, dirname } from 'path';
import { fileURLToPath } from 'url';
import { tmpdir } from 'os';
import { strict as assert } from 'node:assert';

const SDK = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(SDK, '..');
const FORK = resolve(ROOT, 'circuits/vendor/circomlib-bls12381/circuits');
const STOCK = resolve(ROOT, 'circuits/node_modules/circomlib/circuits');
const require = createRequire(import.meta.url);
// Jubjub reference (noble). wallet-sdk's jubjub-noble.ts was deleted with Leg C (A1, 2026-12-26):
// the login no longer uses Jubjub, but the vendored fork still ships BabyAdd/BabyCheck for it, so
// they are still checked against an independent implementation. G_J, H_J are the old Leg C
// generators (GroupHash("G"/"H", "HALP_PC_")), kept here as fixed test points.
const { jubjub } = require('@noble/curves/misc.js');
const JP = jubjub.Point;
const jj = {
  P_J: JP.Fp.ORDER,
  G_J_COORDS: { x: 47129452321676890884166195660743329439780233072997490236376334856986402939257n, y: 46239393566321487931055422701610930696119456803447433319924633562518545994245n },
  H_J_COORDS: { x: 48052028316928163968109215887614270754739935414577109764863589940357097897253n, y: 22351311275035544006326775039188608171252957369252987169831005288575734201532n },
};
jj.G_J = JP.fromAffine(jj.G_J_COORDS);
jj.H_J = JP.fromAffine(jj.H_J_COORDS);
jj.toPt = (P) => { const a = P.toAffine(); return { x: a.x, y: a.y }; };
jj.commit = (v, r) => jj.G_J.multiply(v).add(jj.H_J.multiply(r));
jj.G_J.assertValidity(); jj.H_J.assertValidity();

let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const q = jj.P_J;
const P254 = 1n << 254n;
const TOP = (1n << 255n) - 1n;
let seed = 0xbb67ae8584caa73b3c6ef372fe94f82ba54ff53a5f1d36f1n;
const rnd255 = () => {
  seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 320n);
  return (seed >> 64n) & TOP;
};
const bits = (x) => Array.from({ length: 255 }, (_, i) => ((x >> BigInt(i)) & 1n).toString());

const dir = mkdtempSync(join(tmpdir(), 'halp-clib-'));
const compiled = [];
async function circuit(name, body) {
  const f = join(dir, name + '.circom');
  writeFileSync(f, 'pragma circom 2.1.6;\n' + body + '\n');
  const r = spawnSync('circom', [f, '--wasm', '--prime', 'bls12381', '-o', dir], { encoding: 'utf8' });
  assert.equal(r.status, 0, `circom ${name}: ${r.stderr || r.error}`);
  compiled.push({ name, warnings: /warn/i.test(r.stdout + r.stderr) });
  const js = join(dir, name + '_js');
  const wc = await require(join(js, 'witness_calculator.js'))(readFileSync(join(js, name + '.wasm')));
  return {
    accepts: async (input) => { try { await wc.calculateWitness(input, true); return true; } catch { return false; } },
    outputs: async (input, n) => (await wc.calculateWitness(input, true)).slice(1, 1 + n),
  };
}

try {
  console.log('\n=== Num2Bits_strict: fork vs stock circomlib 2.0.5, both compiled with --prime bls12381 ===');
  {
    const fork = await circuit('n2b_fork', `include "${FORK}/bitify.circom";\ncomponent main = Num2Bits_strict();`);
    const stock = await circuit('n2b_stock', `include "${STOCK}/bitify.circom";\ncomponent main = Num2Bits_strict();`);
    assert.equal(compiled.find((c) => c.name === 'n2b_stock').warnings, false, 'stock 254-bit template compiles on BLS12-381 without a warning');
    const truncated = (q - 1n) - P254; // the low 254 bits of q − 1: stock AliasCheck's effective constant
    const cases = [
      [0n, true], [1n, true], [P254 - 1n, false], [P254, false], [q - 1n, false],
      [truncated, true], [truncated + 1n, false],
    ];
    for (const [x, stockAccepts] of cases) {
      assert.equal(await fork.accepts({ in: x.toString() }), true, `fork accepts ${x}`);
      assert.equal(await stock.accepts({ in: x.toString() }), stockAccepts, `stock on ${x}`);
    }
    const out = await fork.outputs({ in: (q - 1n).toString() }, 255);
    assert.equal(out.reduce((acc, b, i) => acc + (b << BigInt(i)), 0n), q - 1n, 'fork: bits of q − 1 recompose to q − 1');
    let stockRejects = 0;
    const N = 200;
    for (let i = 0; i < N; i++) {
      const x = rnd255() % q;
      assert.equal(await fork.accepts({ in: x.toString() }), true, `fork accepts random ${x}`);
      if (!(await stock.accepts({ in: x.toString() }))) stockRejects++;
    }
    assert.ok(stockRejects > 0.45 * N && stockRejects < 0.65 * N, `stock rejects ≈ 55% (${stockRejects}/${N})`);
    ok(`fork decomposes 0, 1, 2^254 − 1, 2^254, q − 1 and ${N} random elements; stock 2.0.5 compiles silently and rejects ${stockRejects}/${N} (≈ 55.2% expected)`);
  }

  console.log('\n=== Bits2Num_strict: aliases ===');
  {
    const b2n = await circuit('b2n_fork', `include "${FORK}/bitify.circom";\ncomponent main = Bits2Num_strict();`);
    let x0;
    do { x0 = rnd255() % ((1n << 255n) - q); } while (x0 === 0n); // x0 + q < 2^255 is an alias of x0
    for (const [x, want] of [[q - 1n, true], [P254, true], [x0, true], [q, false], [q + 1n, false], [x0 + q, false], [TOP, false]]) {
      assert.equal(await b2n.accepts({ in: bits(x) }), want, `Bits2Num_strict(bits(${x}))`);
    }
    assert.deepEqual(await b2n.outputs({ in: bits(q - 1n) }, 1), [q - 1n]);
    ok('bits of q − 1, 2^254 and x0 accepted; q, q + 1, x0 + q and 2^255 − 1 rejected');
  }

  console.log('\n=== CompConstant(ct): out == (x > ct) over 255-bit strings ===');
  {
    const consts = [q - 1n, P254, P254 - 1n, 0x5555555555555555555555555555555555555555555555555555555555555555n % q, rnd255() % q, 0n];
    let n = 0;
    for (const [i, ct] of consts.entries()) {
      const cc = await circuit(`cc${i}`, `include "${FORK}/compconstant.circom";\ncomponent main = CompConstant(${ct});`);
      const xs = [0n, 1n, ct, ct + 1n, ct > 0n ? ct - 1n : 2n, TOP, P254, P254 - 1n, ct ^ 1n, ct ^ (1n << 254n)];
      for (let k = 0; k < 24; k++) xs.push(rnd255());
      for (let k = 0; k < 8; k++) xs.push(ct ^ (1n << BigInt(Number(rnd255() % 255n)))); // flip one bit of ct
      for (const x of xs.filter((v) => v >= 0n && v <= TOP)) {
        const [out] = await cc.outputs({ in: bits(x) }, 1);
        assert.equal(out, x > ct ? 1n : 0n, `CompConstant(${ct}) on ${x}`);
        n++;
      }
    }
    ok(`${n} comparisons against ${consts.length} constants (q − 1, 2^254, 2^254 − 1, 0x55…, random, 0) all equal x > ct`);
  }

  console.log("\n=== BabyAdd / BabyCheck: Jubjub's (a, d) ===");
  {
    const add = await circuit('add_fork', `include "${FORK}/babyjub.circom";\ncomponent main = BabyAdd();`);
    const G = jj.G_J_COORDS, Hc = jj.H_J_COORDS;
    const [x, y] = await add.outputs({ x1: G.x.toString(), y1: G.y.toString(), x2: Hc.x.toString(), y2: Hc.y.toString() }, 2);
    assert.deepEqual({ x, y }, jj.toPt(jj.G_J.add(jj.H_J)), 'BabyAdd(G_J, H_J) = G_J + H_J');
    const P = jj.toPt(jj.commit(123n, 456n));
    const [x2, y2] = await add.outputs({ x1: P.x.toString(), y1: P.y.toString(), x2: P.x.toString(), y2: P.y.toString() }, 2);
    assert.deepEqual({ x: x2, y: y2 }, jj.toPt(jj.commit(246n, 912n)), 'BabyAdd(P, P) = 2P');
    const check = await circuit('check_fork', `include "${FORK}/babyjub.circom";\ncomponent main = BabyCheck();`);
    assert.equal(await check.accepts({ x: G.x.toString(), y: G.y.toString() }), true, 'G_J is on the curve');
    assert.equal(await check.accepts({ x: G.x.toString(), y: (G.y + 1n).toString() }), false, 'off-curve point');
    // Baby JubJub's Base8 (old BASE_G) is not a Jubjub point
    assert.equal(await check.accepts({ x: '5299619240641551281634865583518297030282874472190772894086521144482721001553', y: '16950150798460657717958625567821834550301663161624707787222815936182638968203' }), false, 'Baby JubJub point rejected');
    ok('BabyAdd matches noble jubjub (G_J + H_J, doubling); BabyCheck accepts G_J, rejects off-curve and Baby JubJub points');
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed`);
process.exit(0);
