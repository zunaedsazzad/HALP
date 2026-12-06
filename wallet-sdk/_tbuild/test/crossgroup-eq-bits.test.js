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
 * Stage 2 tests for crossgroup-eq-bits.ts (Leg C — cross-group equality proof).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/crossgroup-eq-bits.test.js
 */
const node_assert_1 = require("node:assert");
const cg = __importStar(require("../src/crossgroup-eq-bits"));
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
    // The functional suite runs on the default backend; the equivalence group below
    // exercises both and proves they agree.
    await cg.init('noble');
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
    console.log('\n=== Group 8: the two arithmetic backends are equivalent ===');
    {
        // Why this group exists: the bit decomposition is the BASELINE the bounded
        // construction is measured against. If the baseline ran circomlibjs while the
        // candidate ran @noble/curves, the reported speedup would fold in library choice
        // as well as protocol. init('noble') removes that confound — but only if the two
        // backends genuinely compute the same group, which is what this asserts.
        //
        // Whole proofs cannot be compared byte-for-byte across backends because the prover
        // draws its own nonces internally and the module is frozen. Cross-verification is
        // the equivalent guarantee: every verification equation, on both curves, holds
        // against a proof the other backend produced.
        // (a) deterministic commitments agree, on fixed and derived points alike
        const pairs = [];
        for (let i = 0; i < 40; i++)
            pairs.push([msBits(250), cL(bbs.randScalar())]);
        await cg.init('circomlibjs');
        node_assert_1.strict.equal(cg._internals.currentBackend(), 'circomlibjs', 'backend switched');
        const cjBj = pairs.map(([v, r]) => cg._internals.bjCommit(v, r));
        const cjBls = pairs.map(([v, r]) => cg._internals.blsCommit(v, r).toHex(true));
        await cg.init('noble');
        node_assert_1.strict.equal(cg._internals.currentBackend(), 'noble', 'backend switched back');
        const nbBj = pairs.map(([v, r]) => cg._internals.bjCommit(v, r));
        const nbBls = pairs.map(([v, r]) => cg._internals.blsCommit(v, r).toHex(true));
        for (let i = 0; i < pairs.length; i++) {
            node_assert_1.strict.deepEqual(nbBj[i], cjBj[i], `Baby JubJub commitment ${i} differs between backends`);
            node_assert_1.strict.equal(nbBls[i], cjBls[i], `BLS commitment ${i} differs between backends`);
        }
        ok(`${pairs.length} Pedersen commitments identical under both backends (both curves)`);
        // (b) each backend verifies the other's proof, and the transcript bytes agree
        const NB = 32; // small enough that circomlibjs finishes quickly, wide enough to be real
        await cg.init('circomlibjs');
        const fromCj = honest(NB);
        const cjTranscript = Buffer.from(cg.transcriptFromProof(fromCj.proof)).toString('hex');
        node_assert_1.strict.equal(cg.verifyCrossGroup(fromCj.proof, fromCj.c, fromCj.sMs), true, 'circomlibjs verifies its own proof');
        await cg.init('noble');
        const fromNb = honest(NB);
        node_assert_1.strict.equal(cg.verifyCrossGroup(fromNb.proof, fromNb.c, fromNb.sMs), true, 'noble verifies its own proof');
        node_assert_1.strict.equal(cg.verifyCrossGroup(fromCj.proof, fromCj.c, fromCj.sMs), true, 'noble verifies a circomlibjs proof');
        node_assert_1.strict.equal(Buffer.from(cg.transcriptFromProof(fromCj.proof)).toString('hex'), cjTranscript, 'transcript bytes are backend-independent');
        await cg.init('circomlibjs');
        node_assert_1.strict.equal(cg.verifyCrossGroup(fromNb.proof, fromNb.c, fromNb.sMs), true, 'circomlibjs verifies a noble proof');
        // and both still reject a bad one, so the cross-checks above are not vacuous
        const tampered = cloneProof(fromNb.proof);
        tampered.bits[0].zA0 = fAdd(tampered.bits[0].zA0, 1n);
        node_assert_1.strict.equal(cg.verifyCrossGroup(tampered, fromNb.c, fromNb.sMs), false, 'circomlibjs rejects a tampered noble proof');
        await cg.init('noble');
        node_assert_1.strict.equal(cg.verifyCrossGroup(tampered, fromNb.c, fromNb.sMs), false, 'noble rejects it too');
        ok('each backend verifies the other\'s proofs and rejects the same tampering');
        // (c) the port cannot have changed proof size — that is what makes the size
        //     result in the paper purely protocol, independent of this whole question
        node_assert_1.strict.equal(fromCj.proof.bits.length, fromNb.proof.bits.length, 'same bit count');
        ok('both backends emit the same proof shape (size is unaffected by library choice)');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main().catch((e) => { console.error(e); process.exit(1); });
