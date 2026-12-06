"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
/**
 * Tests for crossgroup-bounded.ts (Leg C — bounded-response cross-group equality).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/crossgroup-bounded.test.js
 */
const node_assert_1 = require("node:assert");
const cg = __importStar(require("../src/crossgroup-bounded"));
const bj = __importStar(require("../src/babyjub-noble"));
const bbs = __importStar(require("../src/bbs-noble"));
const { fAdd, fMul } = bbs.curve;
const cL = (x) => ((x % cg.L_BJ) + cg.L_BJ) % cg.L_BJ;
const randC = () => cL(bbs.randScalar());
const sMsOf = (rhoMs, c, ms) => fAdd(rhoMs, fMul(c, ms));
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const msFor = (p) => bbs.randScalar() % (1n << BigInt(p.t));
function honest(params, ms = msFor(params)) {
    const rhoMs = bbs.randScalar();
    const c = randC();
    const sMs = sMsOf(rhoMs, c, ms);
    const res = cg.proveCrossGroup(ms, rhoMs, c, sMs, params);
    return { ...res, ms, rhoMs, c, sMs, params };
}
/** Structured clone that preserves the curve point objects. */
const clone = (p) => ({
    ...p,
    Cbj: { ...p.Cbj },
    reps: p.reps.map((r) => ({ ...r, Tbj: { ...r.Tbj } })),
});
/** Label a set from its actual values — a hardcoded label is one more thing to desync. */
const label = (n, p) => `${n.padEnd(19)}(t=${p.t} λc=${p.lc} λs=${p.ls} R=${p.R})`;
const SETS = [
    [label('PARAMS_DEFAULT', cg.PARAMS_DEFAULT), cg.PARAMS_DEFAULT],
    [label('PARAMS_BALANCED', cg.PARAMS_BALANCED), cg.PARAMS_BALANCED],
    [label('PARAMS_CONSERVATIVE', cg.PARAMS_CONSERVATIVE), cg.PARAMS_CONSERVATIVE],
];
function main() {
    console.log('\n=== crossgroup-bounded (Leg C, bounded response) ===\n');
    // ── parameter validation ────────────────────────────────────────────────────
    {
        for (const [name, p] of SETS) {
            cg.assertParams(p);
            node_assert_1.strict.ok(p.t + p.lc + p.ls + 1 <= 250, `${name}: no-wrap`);
            node_assert_1.strict.ok(p.t + 2 * p.lc + p.ls + 1 <= 249, `${name}: extraction`);
            node_assert_1.strict.ok(p.R * p.lc >= 128, `${name}: soundness`);
            // λs is free up to the ceiling, so a shipped set below it is a defect, not a
            // trade-off. This is the assertion that would have caught λs=48.
            node_assert_1.strict.equal(p.ls, cg.maxLambdaS(p.t, p.lc), `${name}: λs must sit at the ceiling maxLambdaS(${p.t},${p.lc})=${cg.maxLambdaS(p.t, p.lc)}`);
        }
        ok('all three shipped parameter sets satisfy no-wrap, extraction and soundness');
        ok('every shipped set has λs at its ceiling (statistical ZK is maximal for its λc)');
        // λs=90 with λc=32 — the parameter set this design was first proposed with —
        // overruns ℓ_bj outright: 128+32+90+1 = 251 > 250.
        node_assert_1.strict.throws(() => cg.assertParams({ t: 128, lc: 32, ls: 90, R: 4 }), /wrap ℓ_bj/, 'λs=90 with λc=32 rejected (no-wrap)');
        // λs=85 fits under ℓ_bj but still leaves the witness extractable only up to a
        // rational factor: 128+64+85+1 = 278 > 249. This is the subtle one.
        node_assert_1.strict.throws(() => cg.assertParams({ t: 128, lc: 32, ls: 85, R: 4 }), /extraction condition fails/, 'λs=85 with λc=32 rejected (extraction)');
        node_assert_1.strict.throws(() => cg.assertParams({ t: 200, lc: 32, ls: 48, R: 4 }), /wrap ℓ_bj/, 't=200 with λc=32 wraps ℓ_bj and is rejected');
        node_assert_1.strict.throws(() => cg.assertParams({ t: 128, lc: 8, ls: 40, R: 4 }), /soundness error is 2\^-32/, 'under-repeated parameters rejected');
        ok('assertParams rejects wrapping, non-extractable and under-repeated parameters');
    }
    // ── honest prove/verify at every operating point ────────────────────────────
    {
        for (const [name, p] of SETS) {
            const h = honest(p);
            node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, p), true, `${name} honest proof verifies`);
            node_assert_1.strict.equal(h.proof.reps.length, p.R, `${name} repetition count`);
            // C_bj is the commitment the SNARK will open.
            node_assert_1.strict.deepEqual(h.Cbj, bj.toPt(bj.commit(h.ms, h.r)), `${name} C_bj == ms·G + r·H`);
            // z_ms never wrapped: it is a genuine integer identity, equal on both sides.
            for (const rp of h.proof.reps) {
                node_assert_1.strict.ok(rp.zMs >= 0n && rp.zMs < cg.zBound(p), `${name} z_ms in range`);
            }
        }
        ok('honest proofs verify at all three parameter sets; C_bj opens as expected');
        // ms = 0 and ms = 2^t − 1 are the boundary witnesses.
        const T = cg.PARAMS_DEFAULT.t;
        for (const ms of [0n, (1n << BigInt(T)) - 1n]) {
            const h = honest(cg.PARAMS_DEFAULT, ms);
            node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, cg.PARAMS_DEFAULT), true, `ms=${ms} verifies`);
        }
        ok(`boundary witnesses ms = 0 and ms = 2^${T} − 1 verify`);
    }
    // ── the range check is what carries soundness ───────────────────────────────
    {
        const p = cg.PARAMS_DEFAULT;
        const h = honest(p);
        const oob = clone(h.proof);
        oob.reps[0].zMs = cg.zBound(p);
        node_assert_1.strict.equal(cg.verifyCrossGroup(oob, h.c, h.sMs, p), false, 'z_ms == 2^zBits rejected');
        const neg = clone(h.proof);
        neg.reps[0].zMs = -1n;
        node_assert_1.strict.equal(cg.verifyCrossGroup(neg, h.c, h.sMs, p), false, 'negative z_ms rejected');
        // The dangerous case: a z_ms that is correct mod ℓ but out of range. Adding ℓ_bj
        // keeps the Baby JubJub equation satisfied while breaking the BLS one — and the
        // range check catches it before either.
        const wrapped = clone(h.proof);
        wrapped.reps[0].zMs = h.proof.reps[0].zMs + cg.L_BJ;
        node_assert_1.strict.equal(cg.verifyCrossGroup(wrapped, h.c, h.sMs, p), false, 'z_ms + ℓ_bj rejected');
        ok('out-of-range, negative and ℓ_bj-shifted responses are all rejected');
        for (const field of ['zMs', 'zRho', 'zTau']) {
            const bad = clone(h.proof);
            bad.reps[1][field] = bad.reps[1][field] + 1n;
            node_assert_1.strict.equal(cg.verifyCrossGroup(bad, h.c, h.sMs, p), false, `tampered ${field} rejected`);
        }
        ok('a single incremented response in any of z_ms / z_ρ / z_τ is rejected');
        const badT = clone(h.proof);
        badT.reps[2].Tbls = badT.reps[2].Tbls.add(cg._internals.G_BLS);
        node_assert_1.strict.equal(cg.verifyCrossGroup(badT, h.c, h.sMs, p), false, 'tampered T_bls rejected');
        const badTj = clone(h.proof);
        badTj.reps[3].Tbj = bj.toPt(bj.fromPt(badTj.reps[3].Tbj).add(bj.G_BJ));
        node_assert_1.strict.equal(cg.verifyCrossGroup(badTj, h.c, h.sMs, p), false, 'tampered T_bj rejected');
        ok('tampered first-round commitments on either curve are rejected');
    }
    // ── cross-group binding: the two commitments must hold the SAME ms ──────────
    {
        const p = cg.PARAMS_DEFAULT;
        const h = honest(p);
        const swapped = clone(h.proof);
        swapped.Cbj = bj.toPt(bj.commit(h.ms + 1n, h.r));
        node_assert_1.strict.equal(cg.verifyCrossGroup(swapped, h.c, h.sMs, p), false, 'C_bj on a different ms rejected');
        const other = honest(p);
        const spliced = clone(h.proof);
        spliced.Cbj = { ...other.Cbj };
        node_assert_1.strict.equal(cg.verifyCrossGroup(spliced, h.c, h.sMs, p), false, 'foreign C_bj rejected');
        const splicedP = clone(h.proof);
        splicedP.Pbls = other.proof.Pbls;
        node_assert_1.strict.equal(cg.verifyCrossGroup(splicedP, h.c, h.sMs, p), false, 'foreign P_bls rejected');
        const splicedRep = clone(h.proof);
        splicedRep.reps[0] = other.proof.reps[0];
        node_assert_1.strict.equal(cg.verifyCrossGroup(splicedRep, h.c, h.sMs, p), false, 'spliced repetition rejected');
        ok('cross-group binding holds: mismatched or foreign C_bj / P_bls / repetitions rejected');
    }
    // ── parameters are verifier policy, not prover choice ───────────────────────
    {
        const h = honest(cg.PARAMS_DEFAULT);
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, cg.PARAMS_CONSERVATIVE), false, 'proof at DEFAULT rejected under CONSERVATIVE');
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs, cg.PARAMS_BALANCED), false, 'proof at DEFAULT rejected under BALANCED');
        // Same R and same λc, differing only in λs: the proof has the identical shape and
        // repetition count, so this can ONLY be caught by the parameters entering the
        // Fiat–Shamir hash. Both sets must be independently valid, or assertParams throws
        // and we would be testing the wrong thing.
        const a = cg.PARAMS_DEFAULT;
        const b = { ...cg.PARAMS_DEFAULT, ls: cg.PARAMS_DEFAULT.ls - 1 };
        cg.assertParams(a);
        cg.assertParams(b);
        // Equal R is the part that matters: it means verifyCrossGroup's repetition-count
        // check cannot be what rejects, so a rejection can only come from the transcript.
        node_assert_1.strict.equal(a.R, b.R, 'the two sets must have the same repetition count');
        const h2 = honest(a);
        node_assert_1.strict.equal(cg.verifyCrossGroup(h2.proof, h2.c, h2.sMs, b), false, 'a one-bit λs difference is rejected via the transcript');
        ok('a proof cannot be verified under parameters other than the ones it was made for');
        const tBound = new RegExp(`0 <= ms < 2\\^${cg.PARAMS_DEFAULT.t}`);
        node_assert_1.strict.throws(() => cg.proveCommit(1n << BigInt(cg.PARAMS_DEFAULT.t), 1n, cg.PARAMS_DEFAULT), tBound, 'oversized ms rejected at proveCommit');
        node_assert_1.strict.throws(() => cg.proveCommit(-1n, 1n, cg.PARAMS_DEFAULT), tBound, 'negative ms rejected at proveCommit');
        ok('proveCommit refuses an ms outside [0, 2^t) instead of silently truncating');
    }
    // ── challenge binding ───────────────────────────────────────────────────────
    {
        const p = cg.PARAMS_DEFAULT;
        const h = honest(p);
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, cL(h.c + 1n), h.sMs, p), false, 'wrong challenge rejected');
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, fAdd(h.sMs, 1n), p), false, 'wrong sMs rejected');
        const t1 = cg.transcriptFromProof(h.proof, p);
        const t2 = cg.transcriptFromProof(h.proof, cg.PARAMS_BALANCED);
        node_assert_1.strict.notEqual(Buffer.from(t1).toString('hex'), Buffer.from(t2).toString('hex'), 'transcript is parameter-dependent');
        ok('challenge, sMs and parameter binding all hold in the transcript');
    }
    // ── serialization ───────────────────────────────────────────────────────────
    {
        for (const [name, p] of SETS) {
            const h = honest(p);
            const buf = cg.serialize(h.proof, p);
            node_assert_1.strict.equal(buf.length, cg.proofSize(p), `${name}: serialize length matches proofSize`);
            const back = cg.deserialize(buf, p);
            node_assert_1.strict.equal(cg.verifyCrossGroup(back, h.c, h.sMs, p), true, `${name}: round-trip verifies`);
            node_assert_1.strict.equal(Buffer.from(cg.serialize(back, p)).toString('hex'), Buffer.from(buf).toString('hex'), `${name}: re-serialize is byte-identical`);
            console.log(`      ${name.padEnd(44)} ${buf.length} B`);
        }
        node_assert_1.strict.throws(() => cg.deserialize(new Uint8Array(10), cg.PARAMS_DEFAULT), new RegExp(`expected ${cg.proofSize(cg.PARAMS_DEFAULT)} bytes`), 'truncated buffer rejected');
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
        const rhoMs = bbsC.state.mT[0];
        const cgC = cg.proveCommit(ms, rhoMs, p);
        const c = randC(); // in reality = H(bbsC.commitments ‖ cgC.commitBytes ‖ …) mod ℓ
        const bbsFin = bbs.proveHiddenFinish(bbsC.state, c);
        const cgProof = cg.proveFinish(cgC.state, c, bbsFin.sMs);
        const hv = bbs.verifyHidden(pk, bbsFin.proof, {}, c);
        node_assert_1.strict.equal(hv.ok, true, 'BBS+ hidden proof verifies under shared c');
        node_assert_1.strict.equal(hv.sMs, bbsFin.sMs, 'verifier sees the same sMs');
        node_assert_1.strict.equal(cg.verifyCrossGroup(cgProof, c, bbsFin.sMs, p), true, 'cross-group link ① accepts the real BBS+ sMs');
        node_assert_1.strict.equal(cg.verifyCrossGroup(cgProof, c, fAdd(bbsFin.sMs, 1n), p), false, 'forged sMs rejected');
        ok('real BBS+ sMs threads through Leg C link ① end-to-end');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main();
