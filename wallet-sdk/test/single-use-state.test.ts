/**
 * G-10 regression: a prover commit state answers exactly one challenge.
 *
 * Before the fix (Phase 1 PoC) finishing one state twice with c1 ≠ c2 leaked ms:
 *   bbs-noble:          (sMs1 − sMs2) / (c1 − c2) mod r = ms
 *   crossgroup-bounded: (z1 − z2) / (c1_i − c2_i)  over ℤ = ms     (Leg C: removed by A1, 2026-12-26)
 * Now the second finish throws and the nonces are dropped after the first.
 *
 * A1: the D-link has no commit state that outlives proveAuth: v and ρ_v are drawn inside each call
 * and never reused, so a retry (a second call on the same input, the same challenge record) answers
 * with fresh nonces everywhere. Group 2 checks that on the real prover; nonce-reuse-extraction.test.ts
 * shows what reuse would leak (positive controls) and that the real prover leaks nothing.
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/single-use-state.test.js
 */
import { strict as assert } from 'node:assert';
import * as ao from '../src/auth-orchestrator';
import * as bbs from '../src/bbs-noble';
import { PoseidonHash } from '../src/poseidon-hash';
import { FieldOperations } from '../src/crypto-utils';
import { issue, loginInput, expectation, openWallet, verifierKey, roundTrip } from './lib/a1-env';

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

async function main() {
  const ms = FieldOperations.randomMasterSecret();
  const kp = bbs.keyGen();
  const scalars = [ms, bbs.randScalar(), bbs.randScalar()];
  const sig = bbs.sign(kp.sk, scalars);
  const c1 = FieldOperations.randomScalar(), c2 = FieldOperations.randomScalar();

  console.log('\n=== Group 1: bbs-noble ===');
  const a = bbs.proveHiddenCommit(sig, scalars, [2]);
  const f1 = bbs.proveHiddenFinish(a.state, c1);
  assert.equal(bbs.verifyHidden(kp.pk, f1.proof, { 2: scalars[2] }, c1).ok, true, 'first finish is a valid proof');
  assert.throws(() => bbs.proveHiddenFinish(a.state, c2), /already finished.*G-10/);
  const st = a.state as any;
  assert.ok(st.finished && st.eT === 0n && st.sT === 0n && Object.values(st.mT).every((v) => v === 0n));
  ok('second proveHiddenFinish throws; the nonces (incl. ρ_ms, which T_D shares) are dropped');

  console.log('\n=== Group 2: proveAuth — a retry is a new commit, with new v, ρ_v ===');
  await PoseidonHash.init();
  const wallet = await openWallet();
  const key = verifierKey();
  const X = issue();
  const input = loginInput(X, PoseidonHash.domainHash('bank.example'), { revealedIdx: [] });
  const p1 = await ao.proveAuth(input, wallet);
  const p2 = await ao.proveAuth(input, wallet); // same input, same challenge record: a retry
  for (const p of [p1, p2]) assert.equal((await ao.verifyLogin(X.issuerPk, roundTrip(p), expectation(input), key)).ok, true);
  const w1 = ao.toWire(p1), w2 = ao.toWire(p2);
  for (const k of ['D', 'TD', 'zv', 'A', 'B', 'Cp'] as const) assert.notEqual(w1[k], w2[k], k);
  for (const k of ['Aprime', 'Abar', 'd', 'C1', 'C2', 'eHat', 'sHat'] as const) assert.notEqual(w1.legA[k], w2.legA[k], `legA.${k}`);
  assert.notEqual(w1.legA.mHat['0'], w2.legA.mHat['0']);
  const c = (p: ao.AuthPackage) => ao.fiatShamirChallenge(X.issuerPk, p, input.context, key);
  assert.notEqual(c(p1), c(p2), 'the two answers are to different challenges');
  ok('two proveAuth calls on one input: both verify; every commitment and response differs (D, T_D, z_v, A, B, C\', Leg A), and c differs');

  console.log('\n=== Group 3: fresh states still work ===');
  for (let i = 0; i < 3; i++) {
    const s = bbs.proveHiddenCommit(sig, scalars, []);
    const cc = FieldOperations.randomScalar();
    const f = bbs.proveHiddenFinish(s.state, cc);
    const v = bbs.verifyHidden(kp.pk, f.proof, {}, cc);
    assert.equal(v.ok, true);
    assert.equal(v.sMs, f.sMs, 'the verifier gets the same ŝ_ms the D-link uses');
  }
  ok('commit → finish on a new state each time verifies, and exposes ŝ_ms (the normal path is unchanged)');

  console.log(`\n${passed} passed`);
  process.exit(0);
}

main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
