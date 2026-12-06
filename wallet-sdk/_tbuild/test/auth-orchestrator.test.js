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
 * Stage 4 tests for auth-orchestrator.ts (Legs A+C under one challenge).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/auth-orchestrator.test.js
 */
const node_assert_1 = require("node:assert");
const ao = __importStar(require("../src/auth-orchestrator"));
const bi = __importStar(require("../src/blind-issuance"));
const bits = __importStar(require("../src/crossgroup-eq-bits"));
const bj = __importStar(require("../src/babyjub-noble"));
const bbs = __importStar(require("../src/bbs-noble"));
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
/** Leg C backends exercised by the shared groups below. */
const BOUNDED = { kind: 'bounded' };
/**
 * The bits baseline at its shipped width costs ~28 s for one prove+verify, so the
 * orchestrator tests run it narrow. crossgroup-eq-bits.test.ts covers nbits = 250.
 */
const BITS = { kind: 'bits', nbits: 32 };
function sampleVC(name = 'Alice', age = 30) {
    return {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        id: 'urn:uuid:aaaa', type: ['VerifiableCredential', 'IdentityCredential'],
        issuer: { id: 'did:example:issuer' }, validFrom: '2026-06-11T00:00:00Z',
        credentialSubject: { id: 'nym:x', name, age, country: 'BD' },
    };
}
/** Largest ms the given backend accepts. */
const msWidth = (legC) => legC.kind === 'bounded' ? (legC.params ?? ao.PARAMS_DEFAULT_CG).t : legC.nbits ?? bits.NBITS;
// Issue a real credential for a given ms, then build an AuthProveInput.
function buildInput(legC, ms = bbs.randScalar() % (1n << BigInt(msWidth(legC)))) {
    const { skHex, pkHex } = bi.issuerKeyGen();
    const cred = sampleVC();
    const { msg, sPrimeHex } = bi.holderCommit(ms);
    const { partial } = bi.issuerBlindSign(skHex, msg, cred);
    const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
    const input = {
        sig: bi.deserializeSig(sigStored),
        ms,
        scalars: bi.fullScalars(ms, cred),
        revealedIdx: [],
        pseudonym: bbs.randScalar(), // = Poseidon(ms, nonce, domain) in the real flow (Leg B)
        nullifier: bbs.randScalar(),
        domainHash: bbs.randScalar(),
        sessionNonce: bbs.randScalar(),
        legC,
    };
    return { input, pk: bbs.ser.g2FromHex(pkHex), pkHex };
}
/** Every group below runs against both Leg C backends — the orchestrator contract
 *  (one shared challenge, C_bj binding, mix-and-match resistance) must not depend
 *  on which one is selected. */
function groups(label, legC) {
    console.log(`\n────── Leg C backend: ${label} ──────`);
    console.log('\n=== Group 1: full auth bind/verify ===');
    {
        const { input, pk } = buildInput(legC);
        const t0 = Date.now();
        const pkg = ao.proveAuth(input);
        const res = ao.verifyAuth(pk, pkg, undefined, legC);
        node_assert_1.strict.equal(res.ok, true, 'auth verifies');
        ok(`Legs A+C bind & verify under one challenge (${Date.now() - t0} ms)`);
    }
    console.log('\n=== Group 2: selective disclosure of an attribute ===');
    {
        const { input, pk } = buildInput(legC);
        input.revealedIdx = [1]; // reveal first attribute
        const pkg = ao.proveAuth(input);
        node_assert_1.strict.equal(ao.verifyAuth(pk, pkg, undefined, legC).ok, true, 'reveal idx 1 verifies');
        ok('attribute disclosure threads through the orchestrator');
        // tamper the revealed value → fail
        const bad = { ...pkg, revealedScalars: { 1: bbs.ser.scalarToHex(bbs.curve.fAdd(input.scalars[1], 1n)) } };
        node_assert_1.strict.equal(ao.verifyAuth(pk, bad, undefined, legC).ok, false, 'tampered revealed scalar fails');
        ok('tampered disclosed attribute rejected');
    }
    console.log('\n=== Group 3: mix-and-match across sessions REJECTED ===');
    {
        const victim = buildInput(legC);
        const attacker = buildInput(legC);
        const pkgV = ao.proveAuth(victim.input);
        const pkgA = ao.proveAuth(attacker.input);
        // Attacker splices their own Leg C (own ms / C_bj / pseudonym) onto victim's Leg A.
        const spliced = {
            ...pkgV,
            legC: pkgA.legC,
            commitmentX: pkgA.commitmentX, commitmentY: pkgA.commitmentY,
            pseudonym: pkgA.pseudonym, nullifier: pkgA.nullifier,
        };
        node_assert_1.strict.equal(ao.verifyAuth(victim.pk, spliced, undefined, legC).ok, false, 'spliced Leg C breaks the shared challenge');
        ok('victim credential + attacker Leg C rejected (mix-and-match prevented)');
        // Symmetric: splice victim's Leg A onto attacker's package.
        const spliced2 = { ...pkgA, legA: pkgV.legA };
        node_assert_1.strict.equal(ao.verifyAuth(attacker.pk, spliced2, undefined, legC).ok, false, 'spliced Leg A rejected');
        ok('attacker package + victim Leg A rejected');
    }
    console.log('\n=== Group 4: public-value tamper REJECTED ===');
    {
        const { input, pk } = buildInput(legC);
        const pkg = ao.proveAuth(input);
        const bad = { ...pkg, pseudonym: bbs.ser.scalarToHex(bbs.curve.fAdd(bbs.ser.scalarFromHex(pkg.pseudonym), 1n)) };
        node_assert_1.strict.equal(ao.verifyAuth(pk, bad, undefined, legC).ok, false, 'altered pseudonym changes the challenge → fail');
        ok('tampering a challenge-bound public value is rejected');
    }
    console.log('\n=== Group 5: C_bj ↔ SNARK consistency ===');
    {
        const { input, pk } = buildInput(legC);
        const pkg = ao.proveAuth(input);
        node_assert_1.strict.equal(ao.verifyAuth(pk, pkg, undefined, legC).ok, true, 'baseline ok');
        // declared commitment ≠ legC.Cbj
        const badPkg = { ...pkg, commitmentX: 'de'.repeat(32) };
        node_assert_1.strict.equal(ao.verifyAuth(pk, badPkg, undefined, legC).reason, 'Cbj-package', 'declared C_bj mismatch caught');
        ok('package C_bj inconsistency rejected');
        // SNARK public input ≠ legC.Cbj
        const r = ao.verifyAuth(pk, pkg, { commitmentX: 'ab'.repeat(32), commitmentY: pkg.commitmentY }, legC);
        node_assert_1.strict.equal(r.reason, 'Cbj-snark', 'SNARK commitment mismatch caught');
        ok('SNARK public-input C_bj mismatch rejected (Leg B binding)');
    }
    console.log('\n=== Group 6: Leg B bridge inputs are consistent ===');
    {
        const { input } = buildInput(legC);
        const pkg = ao.proveAuth(input);
        const legB = ao.snarkLegBInputs(pkg);
        // C_bj = ms·G_bj + r·H_bj recomputes to the SNARK commitment.
        const recomputed = bj.toPt(bj.commit(input.ms, bbs.ser.scalarFromHex(legB.blindingFactor)));
        node_assert_1.strict.equal(recomputed.x.toString(16).padStart(64, '0'), legB.commitmentX, 'C_bj.x matches');
        node_assert_1.strict.equal(recomputed.y.toString(16).padStart(64, '0'), legB.commitmentY, 'C_bj.y matches');
        ok('snarkLegBInputs (commitmentX/Y, blindingFactor) open to the same ms');
    }
}
async function main() {
    await bits.init(); // the bits baseline needs its circomlibjs handle
    groups('bounded (PARAMS_DEFAULT)', BOUNDED);
    groups('bits (nbits=32, baseline)', BITS);
    console.log('\n────── Backend selection is verifier policy ──────\n');
    {
        // A proof made with one backend must not verify under the other, and must fail
        // cleanly rather than throwing — the verifier never inspects the proof to decide.
        const b = buildInput(BOUNDED);
        const pkgB = ao.proveAuth(b.input);
        node_assert_1.strict.equal(ao.verifyAuth(b.pk, pkgB, undefined, BITS).ok, false, 'bounded proof under bits policy');
        node_assert_1.strict.equal(ao.verifyAuth(b.pk, pkgB, undefined, BOUNDED).ok, true, 'and verifies under its own');
        const t = buildInput(BITS);
        const pkgT = ao.proveAuth(t.input);
        node_assert_1.strict.equal(ao.verifyAuth(t.pk, pkgT, undefined, BOUNDED).ok, false, 'bits proof under bounded policy');
        node_assert_1.strict.equal(ao.verifyAuth(t.pk, pkgT, undefined, BITS).ok, true, 'and verifies under its own');
        ok('a proof only verifies under the backend policy it was produced for');
        // The bits backend used to take nbits off the wire; policy must override that.
        node_assert_1.strict.equal(ao.verifyAuth(t.pk, pkgT, undefined, { kind: 'bits', nbits: 250 }).ok, false, 'nbits is pinned by policy, not read from the proof');
        ok('a narrow bits proof cannot pass a verifier that requires the full width');
        // Same for the bounded backend's parameters.
        node_assert_1.strict.equal(ao.verifyAuth(b.pk, pkgB, undefined, { kind: 'bounded', params: ao.PARAMS_CONSERVATIVE_CG }).ok, false, 'bounded parameters are pinned by policy');
        ok('bounded parameters cannot be downgraded by the prover');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main().catch((e) => { console.error(e); process.exit(1); });
