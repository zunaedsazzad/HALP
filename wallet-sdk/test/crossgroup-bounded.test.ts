/**
 * Tests for crossgroup-bounded.ts (Leg C — bounded-response cross-group equality).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/crossgroup-bounded.test.js
 */
import { strict as assert } from 'node:assert';
import * as cg from '../src/crossgroup-bounded';
import * as jj from '../src/jubjub-noble';
import * as bbs from '../src/bbs-noble';

const { fAdd, fMul } = bbs.curve;
const cL = (x: bigint): bigint => ((x % cg.L_J) + cg.L_J) % cg.L_J;
const randC = (): bigint => cL(bbs.randScalar());
const sMsOf = (rhoMs: bigint, c: bigint, ms: bigint): bigint => fAdd(rhoMs, fMul(c, ms));

let passed = 0;
const ok = (n: string) => { console.log(`  ✓ ${n}`); passed++; };

const msFor = (p: cg.CGParams): bigint => bbs.randScalar() % (1n << BigInt(p.t));

function honest(params: cg.CGParams, ms: bigint = msFor(params)) {
  const rhoMs = bbs.randScalar();
  const c = randC();
  const sMs = sMsOf(rhoMs, c, ms);
  const res = cg.proveCrossGroup(ms, rhoMs, c, sMs, params);
  return { ...res, ms, rhoMs, c, sMs, params };
}

/** Structured clone that preserves the curve point objects. */
const clone = (p: cg.CrossGroupProof): cg.CrossGroupProof => ({
  ...p,
  Cbj: { ...p.Cbj },
  reps: p.reps.map((r) => ({ ...r, Tbj: { ...r.Tbj } })),
});

/** Label a set from its actual values — a hardcoded label is one more thing to desync. */
const label = (n: string, p: cg.CGParams) =>
  `${n.padEnd(19)}(t=${p.t} λc=${p.lc} λs=${p.ls} R=${p.R})`;

const SETS: [string, cg.CGParams][] = [
  [label('PARAMS_DEFAULT', cg.PARAMS_DEFAULT), cg.PARAMS_DEFAULT],
  [label('PARAMS_BALANCED', cg.PARAMS_BALANCED), cg.PARAMS_BALANCED],
  [label('PARAMS_CONSERVATIVE', cg.PARAMS_CONSERVATIVE), cg.PARAMS_CONSERVATIVE],
];

function main(): void {
  console.log('\n=== crossgroup-bounded (Leg C, bounded response) ===\n');

  // ── parameter validation ────────────────────────────────────────────────────
  {
    const B = BigInt(cg.CIRCUIT_MS_BITS);
    for (const [name, p] of SETS) {
      cg.assertParams(p);
      assert.ok(p.t + p.lc + p.ls + 1 <= 251, `${name}: no-wrap`);
      // Binding with the circuit's range proof (Phase 1a): 2^zBits + 2^(B+λc) < ℓ_J.
      assert.ok((1n << BigInt(cg.zBits(p))) + (1n << (B + BigInt(p.lc))) < cg.L_J, `${name}: circuit-bound binding`);
      assert.ok(p.t <= cg.CIRCUIT_MS_BITS, `${name}: an honest ms passes the circuit's range check`);
      assert.ok(p.R * p.lc >= 128, `${name}: challenge space`);
      // λs is free up to the ceiling, so a shipped set below it is a defect, not a
      // trade-off. This is the assertion that would have caught λs=48.
      assert.equal(p.ls, cg.maxLambdaS(p.t, p.lc),
        `${name}: λs must sit at the ceiling maxLambdaS(${p.t},${p.lc})=${cg.maxLambdaS(p.t, p.lc)}`);
    }
    ok('all three shipped parameter sets satisfy no-wrap, circuit-bound binding and challenge space');
    ok('every shipped set has λs at its ceiling (statistical ZK is maximal for its λc)');

    // Phase 1a (D4): the old "extraction" condition t+2λc+λs+1 ≤ 249 is gone. It was an
    // argument for a STANDALONE extractor, which never held (rational-witness attack, G-7).
    // Binding rests on the circuit's Num2Bits(129), so λs goes up to L_BITS − 1 − t − λc.
    // On Jubjub (ℓ_J ≈ 2^251.86, since the 2026-12 port) L_BITS = 251, one more than Baby JubJub's
    // 250, so every ceiling rose by one: 105 → 106 at the default.
    assert.equal(cg.L_BITS, 251, 'largest w with 2^w < ℓ_J');
    assert.ok(1n << 251n < cg.L_J && cg.L_J < 1n << 252n, 'ℓ_J is a 252-bit number');
    assert.deepEqual(cg.PARAMS_DEFAULT, { t: 128, lc: 16, ls: 106, R: 8 }, 'default is λs = 106');
    assert.equal(cg.maxLambdaS(128, 16), 106);
    assert.deepEqual(cg.PARAMS_BALANCED, { t: 128, lc: 8, ls: 114, R: 16 }, 'balanced is λs = 114');
    assert.deepEqual(cg.PARAMS_CONSERVATIVE, { t: 128, lc: 1, ls: 121, R: 128 }, 'conservative is λs = 121');
    assert.equal(cg.proofSize(cg.PARAMS_DEFAULT), 1568, 'default proof is 1,568 B (z_ms 32 B per repetition)');
    assert.equal(cg.proofSize(cg.PARAMS_BALANCED), 2976, 'balanced proof is 2,976 B');
    assert.equal(cg.proofSize(cg.PARAMS_CONSERVATIVE), 22688, 'conservative proof is 22,688 B');
    cg.assertParams({ t: 128, lc: 32, ls: 85, R: 4 }); // rejected before by the old extraction rule
    ok('PARAMS_DEFAULT = {t:128, λc:16, λs:106, R:8}, 1,568 B (sizes unchanged by the port); the old extraction rule no longer rejects');

    // λs=90 with λc=32 — the parameter set this design was first proposed with — overran
    // Baby JubJub (128+32+90+1 = 251 > 250) but fits Jubjub exactly; one more bit wraps ℓ_J.
    cg.assertParams({ t: 128, lc: 32, ls: 90, R: 4 });
    assert.throws(() => cg.assertParams({ t: 128, lc: 32, ls: 91, R: 4 }), /wrap ℓ_J/,
      'λs=91 with λc=32 rejected (no-wrap)');
    // A huge λc makes the circuit-bound condition fail even without wrapping:
    // zBits = 1+122+127+1 = 251 and 2^(129+122) = 2^251, so 2^251 + 2^251 = 2^252 > ℓ_J ≈ 2^251.86.
    assert.throws(() => cg.assertParams({ t: 1, lc: 122, ls: 127, R: 2 }), /circuit-bound binding fails/,
      'λc=122 rejected (circuit-bound binding)');
    cg.assertParams({ t: 1, lc: 121, ls: 127, R: 2 }); // 2^250 + 2^250 = 2^251 < ℓ_J (rejected on Baby JubJub)
    assert.throws(() => cg.assertParams({ t: 130, lc: 16, ls: 88, R: 8 }), /circuit's range check/,
      't above the circuit bound rejected (honest provers would fail the circuit)');
    assert.throws(() => cg.assertParams({ t: 200, lc: 32, ls: 48, R: 4 }), /wrap ℓ_J|circuit's range check/,
      't=200 rejected');
    assert.throws(() => cg.assertParams({ t: 128, lc: 8, ls: 40, R: 4 }), /challenge space is 2\^32/,
      'under-repeated parameters rejected');
    ok('assertParams rejects wrapping, circuit-bound violations, t > circuit bound and under-repeated parameters');
  }

  // ── honest prove/verify at every operating point ────────────────────────────
  {
    for (const [name, p] of SETS) {
      const h = honest(p);
      assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, p), true, `${name} honest proof verifies`);
      assert.equal(h.proof.reps.length, p.R, `${name} repetition count`);
      // C_bj is the commitment the SNARK will open.
      assert.deepEqual(h.Cbj, jj.toPt(jj.commit(h.ms, h.r)), `${name} C_bj == ms·G + r·H`);
      // z_ms never wrapped: it is a genuine integer identity, equal on both sides.
      for (const rp of h.proof.reps) {
        assert.ok(rp.zMs >= 0n && rp.zMs < cg.zBound(p), `${name} z_ms in range`);
      }
    }
    ok('honest proofs verify at all three parameter sets; C_bj opens as expected');

    // ms = 0 and ms = 2^t − 1 are the boundary witnesses.
    const T = cg.PARAMS_DEFAULT.t;
    for (const ms of [0n, (1n << BigInt(T)) - 1n]) {
      const h = honest(cg.PARAMS_DEFAULT, ms);
      assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, cg.PARAMS_DEFAULT), true, `ms=${ms} verifies`);
    }
    ok(`boundary witnesses ms = 0 and ms = 2^${T} − 1 verify`);
  }

  // ── the range check is what carries soundness ───────────────────────────────
  {
    const p = cg.PARAMS_DEFAULT;
    const h = honest(p);

    const oob = clone(h.proof);
    oob.reps[0].zMs = cg.zBound(p);
    assert.equal(cg.verifyCrossGroup(oob, h.c, h.sMs, p), false, 'z_ms == 2^zBits rejected');

    const neg = clone(h.proof);
    neg.reps[0].zMs = -1n;
    assert.equal(cg.verifyCrossGroup(neg, h.c, h.sMs, p), false, 'negative z_ms rejected');

    // The dangerous case: a z_ms that is correct mod ℓ but out of range. Adding ℓ_J
    // keeps the Jubjub equation satisfied while breaking the BLS one — and the
    // range check catches it before either.
    const wrapped = clone(h.proof);
    wrapped.reps[0].zMs = h.proof.reps[0].zMs + cg.L_J;
    assert.equal(cg.verifyCrossGroup(wrapped, h.c, h.sMs, p), false, 'z_ms + ℓ_J rejected');
    ok('out-of-range, negative and ℓ_J-shifted responses are all rejected');

    for (const field of ['zMs', 'zRho', 'zTau'] as const) {
      const bad = clone(h.proof);
      bad.reps[1][field] = bad.reps[1][field] + 1n;
      assert.equal(cg.verifyCrossGroup(bad, h.c, h.sMs, p), false, `tampered ${field} rejected`);
    }
    ok('a single incremented response in any of z_ms / z_ρ / z_τ is rejected');

    const badT = clone(h.proof);
    badT.reps[2].Tbls = badT.reps[2].Tbls.add(cg._internals.G_BLS);
    assert.equal(cg.verifyCrossGroup(badT, h.c, h.sMs, p), false, 'tampered T_bls rejected');
    const badTj = clone(h.proof);
    badTj.reps[3].Tbj = jj.toPt(jj.fromPt(badTj.reps[3].Tbj).add(jj.G_J));
    assert.equal(cg.verifyCrossGroup(badTj, h.c, h.sMs, p), false, 'tampered T_bj rejected');
    ok('tampered first-round commitments on either curve are rejected');
  }

  // ── cross-group binding: the two commitments must hold the SAME ms ──────────
  {
    const p = cg.PARAMS_DEFAULT;
    const h = honest(p);

    const swapped = clone(h.proof);
    swapped.Cbj = jj.toPt(jj.commit(h.ms + 1n, h.r));
    assert.equal(cg.verifyCrossGroup(swapped, h.c, h.sMs, p), false, 'C_bj on a different ms rejected');

    const other = honest(p);
    const spliced = clone(h.proof);
    spliced.Cbj = { ...other.Cbj };
    assert.equal(cg.verifyCrossGroup(spliced, h.c, h.sMs, p), false, 'foreign C_bj rejected');

    const splicedP = clone(h.proof);
    splicedP.Pbls = other.proof.Pbls;
    assert.equal(cg.verifyCrossGroup(splicedP, h.c, h.sMs, p), false, 'foreign P_bls rejected');

    const splicedRep = clone(h.proof);
    splicedRep.reps[0] = other.proof.reps[0];
    assert.equal(cg.verifyCrossGroup(splicedRep, h.c, h.sMs, p), false, 'spliced repetition rejected');
    ok('cross-group binding holds: mismatched or foreign C_bj / P_bls / repetitions rejected');
  }

  // ── parameters are verifier policy, not prover choice ───────────────────────
  {
    const h = honest(cg.PARAMS_DEFAULT);
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, cg.PARAMS_CONSERVATIVE), false,
      'proof at DEFAULT rejected under CONSERVATIVE');
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, cg.PARAMS_BALANCED), false,
      'proof at DEFAULT rejected under BALANCED');

    // Same R and same λc, differing only in λs: the proof has the identical shape and
    // repetition count, so this can ONLY be caught by the parameters entering the
    // Fiat–Shamir hash. Both sets must be independently valid, or assertParams throws
    // and we would be testing the wrong thing.
    const a: cg.CGParams = cg.PARAMS_DEFAULT;
    const b: cg.CGParams = { ...cg.PARAMS_DEFAULT, ls: cg.PARAMS_DEFAULT.ls - 1 };
    cg.assertParams(a); cg.assertParams(b);
    // Equal R is the part that matters: it means verifyCrossGroup's repetition-count
    // check cannot be what rejects, so a rejection can only come from the transcript.
    assert.equal(a.R, b.R, 'the two sets must have the same repetition count');
    const h2 = honest(a);
    assert.equal(cg.verifyCrossGroup(h2.proof, h2.c, h2.sMs, b), false,
      'a one-bit λs difference is rejected via the transcript');
    ok('a proof cannot be verified under parameters other than the ones it was made for');

    const tBound = new RegExp(`0 <= ms < 2\\^${cg.PARAMS_DEFAULT.t}`);
    assert.throws(() => cg.proveCommit(1n << BigInt(cg.PARAMS_DEFAULT.t), 1n, cg.PARAMS_DEFAULT), tBound,
      'oversized ms rejected at proveCommit');
    assert.throws(() => cg.proveCommit(-1n, 1n, cg.PARAMS_DEFAULT), tBound,
      'negative ms rejected at proveCommit');
    ok('proveCommit refuses an ms outside [0, 2^t) instead of silently truncating');
  }

  // ── challenge binding ───────────────────────────────────────────────────────
  {
    const p = cg.PARAMS_DEFAULT;
    const h = honest(p);
    assert.equal(cg.verifyCrossGroup(h.proof, cL(h.c + 1n), h.sMs, p), false, 'wrong challenge rejected');
    assert.equal(cg.verifyCrossGroup(h.proof, h.c, fAdd(h.sMs, 1n), p), false, 'wrong sMs rejected');

    const t1 = cg.transcriptFromProof(h.proof, p);
    const t2 = cg.transcriptFromProof(h.proof, cg.PARAMS_BALANCED);
    assert.notEqual(Buffer.from(t1).toString('hex'), Buffer.from(t2).toString('hex'),
      'transcript is parameter-dependent');
    // V3 since the Jubjub port: the label changes with the curve and the point encoding.
    assert.equal(Buffer.from(t1.subarray(0, 18)).toString('latin1'), 'HALP_CROSSGROUP_V3', 'transcript label');
    // C_bj enters as its 32-byte Zcash encoding (y little-endian, top bit = x odd), after the
    // label, the 16 parameter bytes and the 48-byte P_bls.
    const cbjAt = 18 + 16 + 48;
    assert.equal(Buffer.from(t1.subarray(cbjAt, cbjAt + 32)).toString('hex'),
      Buffer.from(jj.pack(jj.fromPt(h.proof.Cbj))).toString('hex'), 'C_bj in the transcript is its Jubjub encoding');
    ok('challenge, sMs and parameter binding all hold in the transcript (label HALP_CROSSGROUP_V3)');
  }

  // ── serialization ───────────────────────────────────────────────────────────
  {
    for (const [name, p] of SETS) {
      const h = honest(p);
      const buf = cg.serialize(h.proof, p);
      assert.equal(buf.length, cg.proofSize(p), `${name}: serialize length matches proofSize`);
      const back = cg.deserialize(buf, p);
      assert.equal(cg.verifyCrossGroup(back, h.c, h.sMs, p), true, `${name}: round-trip verifies`);
      assert.equal(Buffer.from(cg.serialize(back, p)).toString('hex'), Buffer.from(buf).toString('hex'),
        `${name}: re-serialize is byte-identical`);
      // C_bj sits at bytes 48..80 of the header, Zcash-encoded.
      assert.equal(Buffer.from(buf.subarray(48, 80)).toString('hex'), Buffer.from(jj.pack(jj.fromPt(h.proof.Cbj))).toString('hex'),
        `${name}: C_bj on the wire is its 32-byte Jubjub encoding`);
      console.log(`      ${name.padEnd(44)} ${buf.length} B`);
    }
    assert.throws(() => cg.deserialize(new Uint8Array(10), cg.PARAMS_DEFAULT),
      new RegExp(`expected ${cg.proofSize(cg.PARAMS_DEFAULT)} bytes`),
      'truncated buffer rejected');
    ok('proofs round-trip through the wire format at every parameter set');
  }

  // ── link ① against a real BBS+ proof ────────────────────────────────────────
  {
    const p = cg.PARAMS_DEFAULT;
    const { sk, pk } = bbs.keyGen();
    const ms = msFor(p);
    const scalars = [ms, bbs.randScalar(), bbs.randScalar()];
    const sig = bbs.sign(sk, scalars);

    const bbsC = bbs.proveHiddenCommit(sig, scalars, []);
    const rhoMs: bigint = (bbsC.state as any).mT[0];
    const cgC = cg.proveCommit(ms, rhoMs, p);

    const c = randC(); // in reality = H(bbsC.commitments ‖ cgC.commitBytes ‖ …) mod ℓ
    const bbsFin = bbs.proveHiddenFinish(bbsC.state, c);
    const cgProof = cg.proveFinish(cgC.state, c, bbsFin.sMs);

    const hv = bbs.verifyHidden(pk, bbsFin.proof, {}, c);
    assert.equal(hv.ok, true, 'BBS+ hidden proof verifies under shared c');
    assert.equal(hv.sMs, bbsFin.sMs, 'verifier sees the same sMs');

    assert.equal(cg.verifyCrossGroup(cgProof, c, bbsFin.sMs!, p), true,
      'cross-group link ① accepts the real BBS+ sMs');
    assert.equal(cg.verifyCrossGroup(cgProof, c, fAdd(bbsFin.sMs!, 1n), p), false, 'forged sMs rejected');
    ok('real BBS+ sMs threads through Leg C link ① end-to-end');
  }

  console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}

main();
