/**
 * Stage 2 tests for crossgroup-eq-bits.ts (Leg C — cross-group equality proof).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/crossgroup-eq-bits.test.js
 */
import { strict as assert } from 'node:assert';
import * as cg from '../src/crossgroup-eq-bits';
import * as cgb from '../src/crossgroup-bounded';
import * as jj from '../src/jubjub-noble';
import * as bbs from '../src/bbs-noble';

const { fAdd, fMul } = bbs.curve;
const cL = (x: bigint): bigint => ((x % cg.L_J) + cg.L_J) % cg.L_J;
const randC = (): bigint => cL(bbs.randScalar());
const sMsOf = (rhoMs: bigint, c: bigint, ms: bigint): bigint => fAdd(rhoMs, fMul(c, ms));

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };
const msBits = (nbits: number): bigint => bbs.randScalar() % (1n << BigInt(nbits)); // ms < 2^nbits (contract)

// Honest prover for a fresh ms that fits in `nbits` (the module requires ms < 2^nbits).
function honest(nbits: number, ms: bigint = msBits(nbits)) {
  const rhoMs = bbs.randScalar();
  const c = randC();
  const sMs = sMsOf(rhoMs, c, ms);
  const res = cg.proveCrossGroup(ms, rhoMs, c, sMs, nbits);
  return { ...res, ms, rhoMs, c, sMs };
}

function cloneProof(p: cg.CrossGroupProof): cg.CrossGroupProof {
  return { ...p, bits: p.bits.map((b) => ({ ...b })) };
}

async function main(): Promise<void> {
  // One backend since the Jubjub port (circomlibjs has no Jubjub); Group 8 checks that the
  // baseline and the candidate commit on the same curve with the same generators.
  await cg.init('noble');

  console.log('\n=== Group 1: honest proof (small, nbits=16) ===');
  {
    const t0 = Date.now();
    const h = honest(16);
    const ms = h.ms;
    assert.equal(h.proof.bits.length, 16, 'one OR-proof per bit');
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs), true, 'honest small proof verifies');
    ok(`honest 16-bit proof verifies (${Date.now() - t0} ms)`);

    const Cbj2 = cg._internals.bjCommit(ms, h.r);
    assert.equal(cg._internals.bjEq(Cbj2, h.Cbj), true, 'returned C_bj = ms·G_bj + r·H_bj');
    ok('returned (C_bj, r) consistent for the SNARK input');
  }

  console.log('\n=== Group 2: honest proof (full, nbits=250) ===');
  {
    const t0 = Date.now();
    const h = honest(250);
    assert.equal(h.proof.bits.length, 250, '250 bits');
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs), true, 'honest 250-bit proof verifies');
    ok(`honest 250-bit proof verifies (${Date.now() - t0} ms)`);
  }

  console.log('\n=== Group 3: mix-and-match REJECTED ===');
  {
    const h = honest(64);
    const msA = msBits(64);
    const tampered = { ...h.proof, Cbj: cg._internals.bjCommit(msA, h.r) };
    assert.equal(cg.verifyCrossGroup(tampered, h.c, h.sMs), false,
      'C_bj from a different ms must fail recomposition');
    ok('swapped C_bj (different ms) rejected — mix-and-match prevented');

    const tampered2 = { ...h.proof, Pbls: cg._internals.blsCommit(msA, h.t) };
    assert.equal(cg.verifyCrossGroup(tampered2, h.c, h.sMs), false, 'swapped P_bls rejected');
    ok('swapped P_bls (different ms) rejected');
  }

  console.log('\n=== Group 4: link ① binding (wrong sMs) ===');
  {
    const h = honest(32);
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs), true, 'correct sMs verifies');
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, fAdd(h.sMs, 1n)), false, 'wrong sMs breaks link ①');
    ok('link ① rejects an sMs ≠ ρ_ms + c·ms');
  }

  console.log('\n=== Group 5: challenge binding (wrong c) ===');
  {
    const h = honest(32);
    assert.equal(cg.verifyCrossGroup(h.proof, cL(h.c + 1n), h.sMs), false, 'wrong challenge fails');
    ok('verifyCrossGroup bound to the external challenge c');
  }

  console.log('\n=== Group 6: tampered response REJECTED ===');
  {
    const h = honest(32);
    const bad = cloneProof(h.proof);
    bad.bits[0].zA0 = fAdd(bad.bits[0].zA0, 1n);
    assert.equal(cg.verifyCrossGroup(bad, h.c, h.sMs), false, 'tampered OR-proof response fails');
    ok('tampered bit response rejected');
  }

  console.log('\n=== Group 7: live integration with bbs-noble (shared c, sMs) ===');
  {
    const { sk, pk } = bbs.keyGen();
    const ms = msBits(48);
    const scalars = [ms, bbs.messageToScalar(new TextEncoder().encode('age:30'))];
    const sig = bbs.sign(sk, scalars);

    const bbsC = bbs.proveHiddenCommit(sig, scalars, []);
    const rhoMs: bigint = (bbsC.state as any).mT[0];
    const cgC = cg.proveCommit(ms, rhoMs, 48);

    const c = randC(); // in reality = H(bbsC.commitments ‖ cgC.commitBytes ‖ …) mod ℓ
    const bbsFin = bbs.proveHiddenFinish(bbsC.state, c);
    const cgProof = cg.proveFinish(cgC.state, c, bbsFin.sMs);

    const hv = bbs.verifyHidden(pk, bbsFin.proof, {}, c);
    assert.equal(hv.ok, true, 'BBS+ hidden proof verifies under shared c');
    assert.equal(hv.sMs, bbsFin.sMs, 'verifier sees the same sMs');

    assert.equal(cg.verifyCrossGroup(cgProof, c, bbsFin.sMs!), true,
      'cross-group link ① accepts the real BBS+ sMs');
    ok('real BBS+ sMs threads through Leg C link ① end-to-end');

    assert.equal(cg.verifyCrossGroup(cgProof, c, fAdd(bbsFin.sMs, 1n)), false, 'forged sMs rejected');
    ok('cross-group rejects an sMs that is not the BBS+ one');
  }

  console.log('\n=== Group 8: same curve and generators as the circuit and the candidate ===');
  {
    // Why this group exists: the bit decomposition is the BASELINE the bounded construction is
    // measured against, so both must commit on the same curve with the same generators and the
    // same library. Until the 2026-12 port this group cross-checked a second backend
    // (circomlibjs Baby JubJub); circomlibjs has no Jubjub, so that backend is gone and init()
    // refuses it with a pointer to its last BN254 measurement.
    await assert.rejects(cg.init('circomlibjs' as unknown as cg.ArithBackend), /does not exist since the port to Jubjub/);
    assert.equal(cg._internals.currentBackend(), 'noble', 'a refused init leaves the backend as it was');

    assert.equal(cg.L_J, jj.L_J, 'the baseline reduces mod ℓ_J');
    assert.equal(cg.L_J, cgb.L_J, 'baseline and candidate share ℓ_J');
    for (let i = 0; i < 40; i++) {
      const v = msBits(250), r = cL(bbs.randScalar());
      // bits' C_bj = v·G + r·H on Jubjub = jubjub-noble's commit = the candidate's commit (same G_J, H_J)
      assert.deepEqual(cg._internals.bjCommit(v, r), jj.toPt(jj.commit(v, r)), `commitment ${i}: bits vs jubjub-noble`);
    }
    ok('40 Jubjub commitments of the baseline equal jubjub-noble\'s (G_J, H_J = the circuit\'s BASE_G, BASE_H)');

    // A baseline proof's C_bj opens like the candidate's: the SNARK would accept either.
    const h = honest(32);
    assert.deepEqual(h.Cbj, jj.toPt(jj.commit(h.ms, h.r)), 'bits C_bj = ms·G_J + r·H_J');
    assert.equal(jj.fromPt(h.Cbj).isTorsionFree(), true, 'C_bj is in the prime-order subgroup');
    const tampered = cloneProof(h.proof);
    tampered.bits[0].zB0 = cL(tampered.bits[0].zB0 + 1n);
    assert.equal(cg.verifyCrossGroup(tampered, h.c, h.sMs), false, 'a tampered Jubjub response is rejected');
    ok('a baseline proof commits ms on Jubjub exactly as the circuit opens it; Jubjub-side tampering rejected');
  }

  console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}

main().catch((e) => { console.error(e); process.exit(1); });
