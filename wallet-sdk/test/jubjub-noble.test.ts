/**
 * Tests for jubjub-noble.ts: the Jubjub Pedersen group Leg B opens and Leg C links.
 *
 * There is no circomlibjs reference for Jubjub (babyjub-noble.test.ts had one for Baby JubJub),
 * so the arithmetic is checked against a naive affine double-and-add written here from the
 * curve equation, and the generators against @noble/curves' own jubjub_findGroupHash and the
 * values the migration prototype recorded (scratch/bls12381-legb-port-2026-12-13/jubjub-gens.json).
 * That BASE_G / BASE_H in halp-auth.circom equal G_J / H_J is checked by test/circuit-bounds.test.mjs.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/jubjub-noble.test.js
 */
import { strict as assert } from 'node:assert';
import { jubjub_findGroupHash } from '@noble/curves/misc.js';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import * as jj from '../src/jubjub-noble';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const utf8 = (s: string) => new TextEncoder().encode(s);
const q = jj.P_J;
const md = (x: bigint) => ((x % q) + q) % q;
const inv = (x: bigint) => jj.Fp.inv(md(x));

// Deterministic scalar stream — a failure must be reproducible.
function* scalars(n: number): Generator<bigint> {
  let s = 0x243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89n;
  for (let i = 0; i < n; i++) {
    s = (s * 6364136223846793005n + 1442695040888963407n) % jj.L_J;
    yield s;
  }
}

// Naive affine twisted-Edwards arithmetic, straight from a·x² + y² = 1 + d·x²y² (a = −1).
const A = q - 1n;
const D = md(-10240n * inv(10241n));
type Aff = { x: bigint; y: bigint };
function naiveAdd(P: Aff, Q: Aff): Aff {
  const t = md(D * P.x * Q.x * P.y * Q.y);
  return {
    x: md((P.x * Q.y + P.y * Q.x) * inv(1n + t)),
    y: md((P.y * Q.y - A * P.x * Q.x) * inv(1n - t)),
  };
}
function naiveMul(P: Aff, k: bigint): Aff {
  let R: Aff = { x: 0n, y: 1n };
  for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) {
    R = naiveAdd(R, R);
    if ((k >> i) & 1n) R = naiveAdd(R, P);
  }
  return R;
}
const onCurve = (P: Aff) => md(A * P.x * P.x + P.y * P.y) === md(1n + D * P.x * P.x * P.y * P.y);

function main(): void {
  console.log('\n=== jubjub-noble: Jubjub over the BLS12-381 scalar field ===\n');

  // ── curve parameters ──────────────────────────────────────────────────────────
  {
    const c = jj.JPoint.CURVE();
    assert.equal(jj.P_J, bls12_381.fields.Fr.ORDER, 'base field = BLS12-381 scalar field q');
    assert.equal(c.p, jj.P_J);
    assert.equal(c.n, jj.L_J);
    assert.equal(jj.L_J, 0xe7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n);
    assert.equal(jj.L_J.toString(2).length, 252, 'ℓ_J has 252 bits');
    assert.ok(jj.L_J > 1n << 251n && jj.L_J < 1n << 252n, '2^251 < ℓ_J < 2^252 (≈ 2^251.86)');
    assert.equal(c.h, 8n, 'cofactor 8');
    assert.equal(c.a, A, 'a = −1');
    assert.equal(c.d, D, 'd = −10240/10241');
    // circomlib's montgomery.circom derives A = 2(a+d)/(a−d), B = 4/(a−d) from the Edwards (a, d)
    assert.equal(md(2n * (A + D) * inv(A - D)), 40962n, 'Montgomery A = 40962');
    assert.equal(md(4n * inv(A - D)), md(-40964n), 'Montgomery B = −40964');
    ok('q = BLS12-381 Fr, ℓ_J ≈ 2^251.86, cofactor 8, a = −1, d = −10240/10241 (Montgomery A = 40962, B = −40964)');
  }

  // ── generators: NUMS, reproducible, prime order ──────────────────────────────
  {
    const pers = utf8(jj.PEDERSEN_PERSONALIZATION);
    assert.equal(pers.length, 8, 'GroupHash^J personalization is 8 bytes');
    for (const [tag, P, coords] of [['G', jj.G_J, jj.G_J_COORDS], ['H', jj.H_J, jj.H_J_COORDS]] as const) {
      const full = jubjub_findGroupHash(utf8(tag), pers); // the definition: all 256 counters, first success
      assert.equal(full.equals(P), true, `${tag}_J == jubjub_findGroupHash("${tag}", "HALP_PC_")`);
      assert.equal(jj.deriveGenerator(tag).equals(P), true, `deriveGenerator("${tag}")`);
      assert.deepEqual(jj.toPt(P), coords, `${tag}_J has the pinned coordinates`);
      assert.equal(P.isTorsionFree(), true, `${tag}_J has order ℓ_J`);
      assert.equal(P.multiply(8n).is0(), false, `${tag}_J is not small-order`);
      assert.equal(jj.mul(P, jj.L_J - 1n).equals(P.negate()), true, `${tag}_J·(ℓ_J−1) == −${tag}_J`);
    }
    // values recorded by the migration prototype (P/jubjub-gens.json)
    assert.equal(jj.G_J_COORDS.x.toString(), '47129452321676890884166195660743329439780233072997490236376334856986402939257');
    assert.equal(jj.G_J_COORDS.y.toString(), '46239393566321487931055422701610930696119456803447433319924633562518545994245');
    assert.equal(jj.H_J_COORDS.x.toString(), '48052028316928163968109215887614270754739935414577109764863589940357097897253');
    assert.equal(jj.H_J_COORDS.y.toString(), '22351311275035544006326775039188608171252957369252987169831005288575734201532');
    assert.equal(jj.G_J.equals(jj.H_J), false, 'G_J ≠ H_J');
    for (const tag of ['', 'X', 'HALP', 'G1']) {
      assert.equal(jj.deriveGenerator(tag).equals(jubjub_findGroupHash(utf8(tag), pers)), true, `early exit == findGroupHash for "${tag}"`);
    }
    assert.equal(jj.deriveGenerator('G', 'Zcash_G_').equals(jj.G_J), false, 'another personalization gives another point');
    ok('G_J, H_J = jubjub_findGroupHash("G"/"H", "HALP_PC_"), pinned coordinates, order ℓ_J, G_J ≠ H_J');
  }

  // ── arithmetic against the naive affine implementation ───────────────────────
  {
    let n = 0;
    for (const k of scalars(12)) {
      for (const [P, C] of [[jj.G_J, jj.G_J_COORDS], [jj.H_J, jj.H_J_COORDS]] as const) {
        assert.deepEqual(jj.toPt(jj.mul(P, k)), naiveMul(C, k), `k·P mismatch at k=${k}`);
        n++;
      }
    }
    const it = scalars(40);
    for (let i = 0; i < 20; i++) {
      const a = jj.mul(jj.G_J, it.next().value as bigint);
      const b = jj.mul(jj.H_J, it.next().value as bigint);
      assert.deepEqual(jj.toPt(a.add(b)), naiveAdd(jj.toPt(a), jj.toPt(b)), 'A + B mismatch');
      assert.deepEqual(jj.toPt(a.negate()), { x: md(-jj.toPt(a).x), y: jj.toPt(a).y }, '−(x, y) = (−x, y)');
      assert.ok(onCurve(jj.toPt(a.add(b))));
    }
    ok(`${n} scalar multiplications and 20 additions/negations equal a naive affine implementation`);
  }

  // ── scalar helpers and Pedersen commitments ──────────────────────────────────
  {
    assert.equal(jj.mul(jj.H_J, 0n).equals(jj.ZERO), true, 'zero scalar yields identity, not a throw');
    assert.equal(jj.mul(jj.H_J, jj.L_J).equals(jj.ZERO), true, 'ℓ_J ≡ 0');
    assert.equal(jj.mul(jj.G_J, -1n).equals(jj.G_J.negate()), true, 'negative scalars reduce mod ℓ_J');
    assert.equal(jj.cL(-1n), jj.L_J - 1n);
    assert.equal(jj.cL(jj.L_J + 5n), 5n);
    const it = scalars(80);
    for (let i = 0; i < 20; i++) {
      const [v, r, v2, r2] = [0, 1, 2, 3].map(() => it.next().value as bigint);
      const c = jj.commit(v, r);
      assert.deepEqual(jj.toPt(c), naiveAdd(naiveMul(jj.G_J_COORDS, v), naiveMul(jj.H_J_COORDS, r)), 'commit = v·G + r·H');
      assert.equal(c.add(jj.commit(v2, r2)).equals(jj.commit(v + v2, r + r2)), true, 'additively homomorphic');
      assert.equal(jj.commit(v + jj.L_J, r).equals(c), true, 'v and v + ℓ_J commit alike (the alias the circuit range check excludes)');
      assert.equal(c.isTorsionFree(), true);
    }
    ok('mul/cL/commit: zero and negative scalars, homomorphism, v ≡ v + ℓ_J, commitments in the subgroup');
  }

  // ── encoding: Zcash/noble layout, canonical, round-trips ──────────────────────
  {
    const it = scalars(300);
    let n = 0;
    for (let i = 0; i < 150; i++) {
      const k = it.next().value as bigint;
      const P = i % 2 === 0 ? jj.mul(jj.G_J, k) : jj.commit(k, k + 7n);
      const b = jj.pack(P);
      assert.equal(b.length, 32);
      const { x, y } = jj.toPt(P);
      let yy = 0n;
      for (let j = 31; j >= 0; j--) yy = (yy << 8n) | BigInt(j === 31 ? b[j] & 0x7f : b[j]);
      assert.equal(yy, y, 'y little-endian in the low 255 bits');
      assert.equal((b[31] & 0x80) !== 0, (x & 1n) === 1n, 'top bit = x is odd');
      assert.equal(jj.unpack(b).equals(P), true, `round trip at i=${i}`);
      n++;
    }
    const z = jj.pack(jj.ZERO);
    assert.deepEqual([...z], [1, ...Array(31).fill(0)], 'identity encodes as y = 1');
    assert.equal(jj.unpack(z).equals(jj.ZERO), true, 'identity round-trips');
    ok(`${n} encodings: y little-endian, top bit = x odd, all round-trip; identity = 01 00…00`);

    // order-2 point (0, −1): decodes (documented: callers decide), and is not in the subgroup
    const T2 = jj.unpack(jj.JPoint.fromAffine({ x: 0n, y: q - 1n }).toBytes());
    assert.equal(T2.is0(), false);
    assert.equal(T2.double().is0(), true);
    assert.equal(T2.isTorsionFree(), false);
    ok('the order-2 point (0, −1) decodes and is reported as not torsion-free');

    const le = (v: bigint) => { const b = new Uint8Array(32); for (let j = 0; j < 32; j++) { b[j] = Number(v & 0xffn); v >>= 8n; } return b; };
    assert.throws(() => jj.unpack(new Uint8Array(31)), /32 bytes/, 'wrong length');
    assert.throws(() => jj.unpack(le(q)), /not a curve point/, 'y = q (non-canonical) rejected');
    assert.throws(() => jj.unpack(le(q + 1n)), /not a curve point/, 'y = q + 1 (alias of the identity) rejected');
    assert.throws(() => jj.unpack(new Uint8Array(32).fill(0xff)), /not a curve point/, 'all-0xff rejected');
    const zSigned = jj.pack(jj.ZERO); zSigned[31] |= 0x80;
    assert.throws(() => jj.unpack(zSigned), /not a curve point/, 'x = 0 with the sign bit set rejected');
    let nonResidue = 0;
    for (let y = 2n; y < 64n; y++) { try { jj.unpack(le(y)); } catch { nonResidue++; } }
    assert.ok(nonResidue > 0, 'some small y values are not on the curve and are rejected');
    ok(`unpack rejects wrong length, y ≥ q, x = 0 with sign bit, and ${nonResidue} off-curve y values in [2, 64)`);
  }

  // ── plain-bigint interop ──────────────────────────────────────────────────────
  {
    const P = jj.commit(5n, 9n);
    assert.equal(jj.fromPt(jj.toPt(P)).equals(P), true, 'fromPt(toPt(P)) == P');
    assert.equal(jj.fromPt({ x: 0n, y: 1n }).equals(jj.ZERO), true, '(0, 1) is the identity');
    assert.equal(jj.eqPt(jj.toPt(P), jj.toPt(jj.commit(5n, 9n))), true);
    const { x, y } = jj.toPt(P);
    assert.throws(() => jj.fromPt({ x: x + q, y }), /\[0, q\)/, 'x + q (alias) rejected');
    assert.throws(() => jj.fromPt({ x, y: y + q }), /\[0, q\)/, 'y + q (alias) rejected');
    assert.throws(() => jj.fromPt({ x: -1n, y }), /\[0, q\)/, 'negative coordinate rejected');
    ok('toPt/fromPt round-trip; fromPt refuses non-canonical coordinates');
  }

  console.log(`\n${passed} passed`);
}

main();
