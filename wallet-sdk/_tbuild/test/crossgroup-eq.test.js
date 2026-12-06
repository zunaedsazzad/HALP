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
 * Stage 2 tests for crossgroup-eq.ts (Leg C — cross-group equality proof).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/crossgroup-eq.test.js
 */
const node_assert_1 = require("node:assert");
const cg = __importStar(require("../src/crossgroup-eq"));
const bbs = __importStar(require("../src/bbs-noble"));
const { fAdd, fMul } = bbs.curve;
const cL = (x) => ((x % cg.L_BJ) + cg.L_BJ) % cg.L_BJ;
const randC = () => cL(bbs.randScalar());
const sMsOf = (rhoMs, c, ms) => fAdd(rhoMs, fMul(c, ms));
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const msBits = (nbits) => bbs.randScalar() % (1n << BigInt(nbits)); // ms < 2^nbits (contract)
// Honest prover for a fresh ms that fits in `nbits` (the module requires ms < 2^nbits).
function honest(nbits, ms = msBits(nbits)) {
    const rhoMs = bbs.randScalar();
    const c = randC();
    const sMs = sMsOf(rhoMs, c, ms);
    const res = cg.proveCrossGroup(ms, rhoMs, c, sMs, nbits);
    return { ...res, ms, rhoMs, c, sMs };
}
function cloneProof(p) {
    return { ...p, bits: p.bits.map((b) => ({ ...b })) };
}
async function main() {
    await cg.init();
    console.log('\n=== Group 1: honest proof (small, nbits=16) ===');
    {
        const t0 = Date.now();
        const h = honest(16);
        const ms = h.ms;
        node_assert_1.strict.equal(h.proof.bits.length, 16, 'one OR-proof per bit');
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs), true, 'honest small proof verifies');
        ok(`honest 16-bit proof verifies (${Date.now() - t0} ms)`);
        const Cbj2 = cg._internals.bjCommit(ms, h.r);
        node_assert_1.strict.equal(cg._internals.bjEq(Cbj2, h.Cbj), true, 'returned C_bj = ms·G_bj + r·H_bj');
        ok('returned (C_bj, r) consistent for the SNARK input');
    }
    console.log('\n=== Group 2: honest proof (full, nbits=250) ===');
    {
        const t0 = Date.now();
        const h = honest(250);
        node_assert_1.strict.equal(h.proof.bits.length, 250, '250 bits');
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs), true, 'honest 250-bit proof verifies');
        ok(`honest 250-bit proof verifies (${Date.now() - t0} ms)`);
    }
    console.log('\n=== Group 3: mix-and-match REJECTED ===');
    {
        const h = honest(64);
        const msA = msBits(64);
        const tampered = { ...h.proof, Cbj: cg._internals.bjCommit(msA, h.r) };
        node_assert_1.strict.equal(cg.verifyCrossGroup(tampered, h.c, h.sMs), false, 'C_bj from a different ms must fail recomposition');
        ok('swapped C_bj (different ms) rejected — mix-and-match prevented');
        const tampered2 = { ...h.proof, Pbls: cg._internals.blsCommit(msA, h.t) };
        node_assert_1.strict.equal(cg.verifyCrossGroup(tampered2, h.c, h.sMs), false, 'swapped P_bls rejected');
        ok('swapped P_bls (different ms) rejected');
    }
    console.log('\n=== Group 4: link ① binding (wrong sMs) ===');
    {
        const h = honest(32);
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, h.sMs), true, 'correct sMs verifies');
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, h.c, fAdd(h.sMs, 1n)), false, 'wrong sMs breaks link ①');
        ok('link ① rejects an sMs ≠ ρ_ms + c·ms');
    }
    console.log('\n=== Group 5: challenge binding (wrong c) ===');
    {
        const h = honest(32);
        node_assert_1.strict.equal(cg.verifyCrossGroup(h.proof, cL(h.c + 1n), h.sMs), false, 'wrong challenge fails');
        ok('verifyCrossGroup bound to the external challenge c');
    }
    console.log('\n=== Group 6: tampered response REJECTED ===');
    {
        const h = honest(32);
        const bad = cloneProof(h.proof);
        bad.bits[0].zA0 = fAdd(bad.bits[0].zA0, 1n);
        node_assert_1.strict.equal(cg.verifyCrossGroup(bad, h.c, h.sMs), false, 'tampered OR-proof response fails');
        ok('tampered bit response rejected');
    }
    console.log('\n=== Group 7: live integration with bbs-noble (shared c, sMs) ===');
    {
        const { sk, pk } = bbs.keyGen();
        const ms = msBits(48);
        const scalars = [ms, bbs.messageToScalar(new TextEncoder().encode('age:30'))];
        const sig = bbs.sign(sk, scalars);
        const bbsC = bbs.proveHiddenCommit(sig, scalars, []);
        const rhoMs = bbsC.state.mT[0];
        const cgC = cg.proveCommit(ms, rhoMs, 48);
        const c = randC(); // in reality = H(bbsC.commitments ‖ cgC.commitBytes ‖ …) mod ℓ
        const bbsFin = bbs.proveHiddenFinish(bbsC.state, c);
        const cgProof = cg.proveFinish(cgC.state, c, bbsFin.sMs);
        const hv = bbs.verifyHidden(pk, bbsFin.proof, {}, c);
        node_assert_1.strict.equal(hv.ok, true, 'BBS+ hidden proof verifies under shared c');
        node_assert_1.strict.equal(hv.sMs, bbsFin.sMs, 'verifier sees the same sMs');
        node_assert_1.strict.equal(cg.verifyCrossGroup(cgProof, c, bbsFin.sMs), true, 'cross-group link ① accepts the real BBS+ sMs');
        ok('real BBS+ sMs threads through Leg C link ① end-to-end');
        node_assert_1.strict.equal(cg.verifyCrossGroup(cgProof, c, fAdd(bbsFin.sMs, 1n)), false, 'forged sMs rejected');
        ok('cross-group rejects an sMs that is not the BBS+ one');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main().catch((e) => { console.error(e); process.exit(1); });
