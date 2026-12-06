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
 * Stage 1 tests for bbs-noble.ts (hand-rolled BBS+).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/bbs-noble.test.js
 */
const node_assert_1 = require("node:assert");
const bbs = __importStar(require("../src/bbs-noble"));
const ORDER = bbs.ORDER;
const enc = (s) => new TextEncoder().encode(s);
let passed = 0;
const ok = (name) => { console.log(`  ✓ ${name}`); passed++; };
function ms250() { return bbs.randScalar() % (1n << 250n); }
const attrs = () => [
    bbs.messageToScalar(enc('name:Alice')),
    bbs.messageToScalar(enc('age:30')),
    bbs.messageToScalar(enc('country:BD')),
];
function main() {
    console.log('\n=== Group 1: sign / verify / tamper ===');
    {
        const { sk, pk } = bbs.keyGen();
        const scalars = [ms250(), ...attrs()];
        const sig = bbs.sign(sk, scalars);
        node_assert_1.strict.equal(bbs.verify(pk, sig, scalars), true, 'honest sig must verify');
        ok('sign→verify round-trip');
        const tampered = [...scalars];
        tampered[1] = bbs.curve.fAdd(tampered[1], 1n);
        node_assert_1.strict.equal(bbs.verify(pk, sig, tampered), false, 'tampered message must fail');
        ok('tampered message rejected');
        const badPk = bbs.keyGen().pk;
        node_assert_1.strict.equal(bbs.verify(badPk, sig, scalars), false, 'wrong key must fail');
        ok('wrong public key rejected');
    }
    console.log('\n=== Group 2: blind issuance round-trip ===');
    {
        const { sk, pk } = bbs.keyGen();
        const ms = ms250();
        const issuerScalars = attrs();
        const bc = bbs.blindCommit(ms);
        node_assert_1.strict.equal(bbs.verifyBlindCommit(bc.C, bc.pok), true, 'commitment PoK must verify');
        ok('blindCommit → verifyBlindCommit');
        const partial = bbs.blindSign(sk, bc.C, bc.pok, issuerScalars);
        const allScalars = [ms, ...issuerScalars];
        const sig = bbs.unblind(pk, partial, bc.sPrime, allScalars);
        ok('blindSign → unblind (internal verify passed)');
        node_assert_1.strict.equal(bbs.verify(pk, sig, allScalars), true, 'unblinded σ is a valid BBS+ sig');
        ok('unblinded σ verifies as a normal signature over [ms, ...attrs]');
        const bc2 = bbs.blindCommit(ms);
        node_assert_1.strict.notEqual(bbs.ser.g1ToHex(bc.C), bbs.ser.g1ToHex(bc2.C), 'commitment hides ms');
        ok('commitment is hiding (same ms → different C)');
    }
    console.log('\n=== Group 3: blind commitment soundness ===');
    {
        const ms = ms250();
        const bc = bbs.blindCommit(ms);
        const H = bbs.getGenerators(1);
        const Cbad = bbs.curve.mulG1(H[0], bc.sPrime).add(bbs.curve.mulG1(H[1], bbs.curve.fAdd(ms, 1n)));
        node_assert_1.strict.equal(bbs.verifyBlindCommit(Cbad, bc.pok), false, 'PoK must not verify against a different C');
        ok('verifyBlindCommit rejects mismatched commitment');
        const pokBad = { ...bc.pok, z1: bbs.curve.fAdd(bc.pok.z1, 1n) };
        node_assert_1.strict.equal(bbs.verifyBlindCommit(bc.C, pokBad), false, 'tampered response must fail');
        ok('verifyBlindCommit rejects tampered response');
    }
    console.log('\n=== Group 4: proveHidden / verifyHidden (hide ms) ===');
    {
        const { sk, pk } = bbs.keyGen();
        const scalars = [ms250(), ...attrs()];
        const sig = bbs.sign(sk, scalars);
        const revealedIdx = [2];
        const c = bbs.randScalar();
        const { proof, sMs, rhoMs } = bbs.proveHidden(sig, scalars, revealedIdx, c);
        const res = bbs.verifyHidden(pk, proof, { 2: scalars[2] }, c);
        node_assert_1.strict.equal(res.ok, true, 'honest hidden proof must verify');
        ok('proveHidden(hide ms) → verifyHidden true');
        node_assert_1.strict.equal(res.sMs, sMs, 'verifier returns the same exposed sMs');
        ok('exposed sMs matches between prover and verifier');
        node_assert_1.strict.equal(bbs.verifyHidden(pk, proof, { 2: bbs.curve.fAdd(scalars[2], 1n) }, c).ok, false, 'wrong revealed scalar must fail');
        ok('verifyHidden rejects wrong revealed scalar');
        node_assert_1.strict.equal(typeof rhoMs, 'bigint', 'rhoMs exposed');
        ok('rhoMs (ms nonce) exposed for Leg C');
    }
    console.log('\n=== Group 5: Fiat–Shamir challenge binding ===');
    {
        const { sk, pk } = bbs.keyGen();
        const scalars = [ms250(), ...attrs()];
        const sig = bbs.sign(sk, scalars);
        const c1 = bbs.randScalar();
        const c2 = bbs.curve.fAdd(c1, 1n);
        const { proof } = bbs.proveHidden(sig, scalars, [], c1);
        node_assert_1.strict.equal(bbs.verifyHidden(pk, proof, {}, c1).ok, true, 'matching challenge verifies');
        node_assert_1.strict.equal(bbs.verifyHidden(pk, proof, {}, c2).ok, false, 'mismatched challenge fails');
        ok('verifyHidden bound to the external challenge c');
    }
    console.log('\n=== Group 6: Stage-2 contract (sMs = ρ_ms + c·ms) ===');
    {
        const { sk } = bbs.keyGen();
        const ms = ms250();
        const scalars = [ms, ...attrs()];
        const sig = bbs.sign(sk, scalars);
        const c = bbs.randScalar();
        const { commitments, state } = bbs.proveHiddenCommit(sig, scalars, []);
        node_assert_1.strict.equal(commitments.length, 5, "first-round commitments = {A',Abar,d,C1,C2}");
        const { sMs, rhoMs } = bbs.proveHiddenFinish(state, c);
        const expected = bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms));
        node_assert_1.strict.equal(sMs % ORDER, expected % ORDER, 'sMs ≡ ρ_ms + c·ms (mod r_BLS)');
        ok('sMs exposes exactly ρ_ms + c·ms — the value Leg C link ① consumes');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main();
