/**
 * G-10 regression: a prover commit state answers exactly one challenge.
 *
 * Before the fix (Phase 1 PoC) finishing one state twice with c1 ≠ c2 leaked ms:
 *   bbs-noble:          (sMs1 − sMs2) / (c1 − c2) mod r = ms
 *   crossgroup-bounded: (z1 − z2) / (c1_i − c2_i)  over ℤ = ms
 * Now the second finish throws and the nonces are dropped after the first.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/single-use-state.test.js
 */
import { strict as assert } from 'node:assert';
import * as bbs from '../src/bbs-noble';
import * as cg from '../src/crossgroup-bounded';
import * as bits from '../src/crossgroup-eq-bits';
import { FieldOperations } from '../src/crypto-utils';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

async function main() {
  const ms = FieldOperations.randomMasterSecret();
  const kp = bbs.keyGen();
  const scalars = [ms, bbs.randScalar(), bbs.randScalar()];
  const sig = bbs.sign(kp.sk, scalars);
  const c1 = bbs.randScalar() % cg.L_BJ, c2 = bbs.randScalar() % cg.L_BJ;

  console.log('\n=== Group 1: bbs-noble ===');
  const a = bbs.proveHiddenCommit(sig, scalars, [2]);
  const f1 = bbs.proveHiddenFinish(a.state, c1);
  assert.equal(bbs.verifyHidden(kp.pk, f1.proof, { 2: scalars[2] }, c1).ok, true, 'first finish is a valid proof');
  assert.throws(() => bbs.proveHiddenFinish(a.state, c2), /already finished.*G-10/);
  const st = a.state as any;
  assert.ok(st.finished && st.eT === 0n && st.sT === 0n && Object.values(st.mT).every((v) => v === 0n));
  ok('second proveHiddenFinish throws; the nonces (incl. ρ_ms) are dropped');

  console.log('\n=== Group 2: crossgroup-bounded ===');
  const b = cg.proveCommit(ms, a.rhoMs);
  const p1 = cg.proveFinish(b.state, c1, f1.sMs);
  assert.equal(cg.verifyCrossGroup(p1, c1, f1.sMs), true, 'first finish is a valid proof');
  assert.throws(() => cg.proveFinish(b.state, c2, f1.sMs), /already finished.*G-10/);
  assert.ok((b.state as any).reps.every((r: any) => r.kMs === 0n && r.kRho === 0n && r.kTau === 0n));
  ok('second proveFinish throws; every k_ms,i / k_ρ,i / k_τ,i is dropped');

  console.log('\n=== Group 3: crossgroup-eq-bits (baseline) ===');
  await bits.init();
  const c = bits.proveCommit(ms & 0xffn, a.rhoMs, 8);
  bits.proveFinish(c.state, c1, f1.sMs);
  assert.throws(() => bits.proveFinish(c.state, c2, f1.sMs), /already finished.*G-10/);
  ok('the bit-decomposition baseline is single-use too');

  console.log('\n=== Group 4: fresh states still work ===');
  for (let i = 0; i < 3; i++) {
    const s = bbs.proveHiddenCommit(sig, scalars, []);
    const c = bbs.randScalar() % cg.L_BJ;
    const f = bbs.proveHiddenFinish(s.state, c);
    const cc = cg.proveCommit(ms, s.rhoMs);
    assert.equal(cg.verifyCrossGroup(cg.proveFinish(cc.state, c, f.sMs), c, f.sMs), true);
  }
  ok('commit → finish on a new state each time verifies (the normal path is unchanged)');

  console.log(`\n${passed} passed`);
}

main().catch((e) => { console.error(e); process.exit(1); });
