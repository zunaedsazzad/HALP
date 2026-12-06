/**
 * Equivalence tests for babyjub-noble.ts against circomlibjs.
 *
 * The noble backend replaces circomlibjs inside Leg C purely for speed, so the
 * only thing that matters is that it produces *identical* group elements — a
 * divergence would silently desynchronise Leg C from the Groth16 circuit.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/babyjub-noble.test.js
 */
import { strict as assert } from 'node:assert';
// @ts-ignore - circomlibjs has no type declarations
import { buildBabyjub } from 'circomlibjs';
import * as bj from '../src/babyjub-noble';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

// Deterministic scalar stream — a failure must be reproducible.
function* scalars(n: number): Generator<bigint> {
  let s = 0x243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89n;
  for (let i = 0; i < n; i++) {
    s = (s * 6364136223846793005n + 1442695040888963407n) % bj.L_BJ;
    yield s;
  }
}

async function main(): Promise<void> {
  console.log('\n=== babyjub-noble ↔ circomlibjs equivalence ===\n');

  const cl = await buildBabyjub();
  const F = cl.F;
  const arr = (P: { x: bigint; y: bigint }) => [F.e(P.x), F.e(P.y)];
  const obj = (P: any[]) => ({ x: F.toObject(P[0]), y: F.toObject(P[1]) });

  // ── generators agree with the circuit constants ─────────────────────────────
  {
    const clBase = obj(cl.Base8);
    assert.equal(clBase.x, bj.G_BJ_COORDS.x, 'G_BJ.x == circomlibjs Base8.x');
    assert.equal(clBase.y, bj.G_BJ_COORDS.y, 'G_BJ.y == circomlibjs Base8.y');
    ok('G_BJ is circomlibjs Base8 (== halp-auth.circom BASE_G)');

    assert.deepEqual(bj.toPt(bj.H_BJ), bj.H_BJ_COORDS, 'H_BJ round-trips its coordinates');
    assert.equal(bj.mul(bj.H_BJ, bj.L_BJ - 1n).equals(bj.H_BJ.negate()), true, 'H·ℓ == O');
    ok('H_BJ is on the curve and in the order-ℓ subgroup (asserted at module load)');
  }

  // ── scalar multiplication: 1000 random scalars against both generators ──────
  {
    let n = 0;
    const gArr = arr(bj.G_BJ_COORDS);
    const hArr = arr(bj.H_BJ_COORDS);
    for (const k of scalars(1000)) {
      const gN = bj.toPt(bj.mul(bj.G_BJ, k));
      const gC = obj(cl.mulPointEscalar(gArr, k));
      assert.deepEqual(gN, gC, `G·k mismatch at k=${k}`);

      const hN = bj.toPt(bj.mul(bj.H_BJ, k));
      const hC = obj(cl.mulPointEscalar(hArr, k));
      assert.deepEqual(hN, hC, `H·k mismatch at k=${k}`);
      n++;
    }
    ok(`${n} scalar multiplications on G_BJ and H_BJ match circomlibjs exactly`);
  }

  // ── addition, negation, subtraction, identity ───────────────────────────────
  {
    const it = scalars(200);
    let n = 0;
    for (let i = 0; i < 100; i++) {
      const a = it.next().value as bigint;
      const b = it.next().value as bigint;
      const A = bj.mul(bj.G_BJ, a);
      const B = bj.mul(bj.H_BJ, b);
      const sumN = bj.toPt(A.add(B));
      const sumC = obj(cl.addPoint(arr(bj.toPt(A)), arr(bj.toPt(B))));
      assert.deepEqual(sumN, sumC, 'A+B mismatch');

      // -(x,y) = (-x, y) in twisted Edwards
      const negN = bj.toPt(A.negate());
      const negC = { x: F.toObject(F.neg(F.e(bj.toPt(A).x))), y: bj.toPt(A).y };
      assert.deepEqual(negN, negC, 'negation mismatch');

      assert.equal(A.add(A.negate()).equals(bj.ZERO), true, 'A + (−A) == O');
      n++;
    }
    assert.deepEqual(bj.toPt(bj.ZERO), { x: 0n, y: 1n }, 'identity is (0,1)');
    assert.equal(bj.mul(bj.H_BJ, 0n).equals(bj.ZERO), true, 'zero scalar yields identity, not a throw');
    ok(`${n} additions/negations match; identity and zero-scalar handled`);
  }

  // ── Pedersen commitment agrees with the circuit's construction ──────────────
  {
    const it = scalars(100);
    for (let i = 0; i < 50; i++) {
      const v = it.next().value as bigint;
      const r = it.next().value as bigint;
      const cN = bj.toPt(bj.commit(v, r));
      const cC = obj(
        cl.addPoint(
          cl.mulPointEscalar(arr(bj.G_BJ_COORDS), v),
          cl.mulPointEscalar(arr(bj.H_BJ_COORDS), r),
        ),
      );
      assert.deepEqual(cN, cC, 'commit(v,r) mismatch');
    }
    ok('50 Pedersen commitments v·G + r·H match circomlibjs');
  }

  // ── compression is byte-identical to circomlibjs packPoint ──────────────────
  {
    const it = scalars(300);
    let n = 0;
    for (let i = 0; i < 150; i++) {
      const k = it.next().value as bigint;
      const P = i % 2 === 0 ? bj.mul(bj.G_BJ, k) : bj.mul(bj.H_BJ, k);
      const mine = bj.pack(P);
      const theirs: Uint8Array = cl.packPoint(arr(bj.toPt(P)));
      assert.equal(Buffer.from(mine).toString('hex'), Buffer.from(theirs).toString('hex'),
        `pack mismatch at i=${i}`);
      assert.equal(bj.unpack(mine).equals(P), true, `unpack round-trip failed at i=${i}`);
      n++;
    }
    // identity and a sign-bit-set point specifically
    assert.equal(bj.unpack(bj.pack(bj.ZERO)).equals(bj.ZERO), true, 'identity packs and unpacks');
    assert.equal(bj.unpack(bj.pack(bj.H_BJ)).equals(bj.H_BJ), true, 'H_BJ packs and unpacks');
    ok(`${n} compressions byte-identical to circomlibjs packPoint, all round-trip`);
  }

  // ── unpack rejects garbage rather than returning an off-curve point ─────────
  {
    assert.throws(() => bj.unpack(new Uint8Array(31)), /32 bytes/, 'wrong length rejected');
    const bad = new Uint8Array(32).fill(0xff); // y ≥ p
    assert.throws(() => bj.unpack(bad), /out of field|not a curve point/, 'y ≥ p rejected');
    let nonResidue = 0;
    for (let y = 2n; y < 200n && nonResidue === 0; y++) {
      const buf = new Uint8Array(32);
      let v = y;
      for (let i = 0; i < 32; i++) { buf[i] = Number(v & 0xffn); v >>= 8n; }
      try { bj.unpack(buf); } catch { nonResidue++; }
    }
    assert.ok(nonResidue > 0, 'at least one non-curve y is rejected');
    ok('unpack rejects wrong length, out-of-field y, and non-curve y');
  }

  console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}

main().catch((e) => { console.error(e); process.exit(1); });
