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
 * Stage 3 tests for blind-issuance.ts (blind BBS+ issuance, wallet ↔ issuer).
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/blind-issuance.test.js
 */
const node_assert_1 = require("node:assert");
const bi = __importStar(require("../src/blind-issuance"));
const bbs = __importStar(require("../src/bbs-noble"));
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
const ms250 = () => bbs.randScalar() % (1n << 250n);
function sampleVC(name = 'Alice', age = 30) {
    return {
        '@context': ['https://www.w3.org/ns/credentials/v2', 'https://w3id.org/security/bbs/v1'],
        id: 'urn:uuid:11111111-2222-4333-8444-555555555555',
        type: ['VerifiableCredential', 'IdentityCredential'],
        issuer: { id: 'did:example:issuer', name: 'HALP Issuer' },
        validFrom: '2026-06-11T00:00:00Z',
        credentialSubject: { id: 'nym:abcdef', name, age, country: 'BD' },
    };
}
function main() {
    console.log('\n=== Group 1: blind issuance round-trip ===');
    {
        const { skHex, pkHex } = bi.issuerKeyGen();
        const ms = ms250();
        const cred = sampleVC();
        const { msg, sPrimeHex } = bi.holderCommit(ms); // holder → issuer
        const { partial, pkHex: pk2 } = bi.issuerBlindSign(skHex, msg, cred); // issuer → holder
        node_assert_1.strict.equal(pk2, pkHex, 'issuer returns its public key consistently');
        const sig = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred); // holder unblinds
        node_assert_1.strict.equal(bi.verifyCredentialSig(pkHex, sig, ms, cred), true, 'unblinded σ verifies over [ms, ...attrs]');
        ok('holderCommit → issuerBlindSign → holderUnblind → valid signature');
    }
    console.log('\n=== Group 2: issuer never sees ms (hiding) ===');
    {
        const ms = ms250();
        const a = bi.holderCommit(ms);
        const b = bi.holderCommit(ms);
        node_assert_1.strict.notEqual(a.msg.C, b.msg.C, 'same ms → different commitment C (perfectly hiding)');
        // issuerBlindSign signature has no `ms` parameter — the secret never crosses the wire in the clear
        ok('commitment hides ms; issuer API takes no ms');
    }
    console.log('\n=== Group 3: bad PoK rejected by issuer ===');
    {
        const { skHex } = bi.issuerKeyGen();
        const ms = ms250();
        const cred = sampleVC();
        const { msg } = bi.holderCommit(ms);
        const tampered = { ...msg, pok: { ...msg.pok, z1: bbs.ser.scalarToHex(bbs.curve.fAdd(bbs.ser.scalarFromHex(msg.pok.z1), 1n)) } };
        node_assert_1.strict.throws(() => bi.issuerBlindSign(skHex, tampered, cred), /invalid commitment PoK/, 'issuer rejects a forged commitment PoK');
        ok('issuerBlindSign throws on invalid PoK');
    }
    console.log('\n=== Group 4: wrong ms at unblind fails ===');
    {
        const { skHex, pkHex } = bi.issuerKeyGen();
        const ms = ms250();
        const cred = sampleVC();
        const { msg, sPrimeHex } = bi.holderCommit(ms);
        const { partial } = bi.issuerBlindSign(skHex, msg, cred);
        node_assert_1.strict.throws(() => bi.holderUnblind(pkHex, partial, sPrimeHex, bbs.curve.fAdd(ms, 1n), cred), /failed verification/, 'unblinding with the wrong ms must fail');
        ok('holderUnblind rejects a mismatched ms');
    }
    console.log('\n=== Group 5: attribute tamper detected ===');
    {
        const { skHex, pkHex } = bi.issuerKeyGen();
        const ms = ms250();
        const cred = sampleVC('Alice', 30);
        const { msg, sPrimeHex } = bi.holderCommit(ms);
        const { partial } = bi.issuerBlindSign(skHex, msg, cred);
        const sig = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
        const tamperedCred = sampleVC('Alice', 31); // changed age
        node_assert_1.strict.equal(bi.verifyCredentialSig(pkHex, sig, ms, tamperedCred), false, 'signature must not verify against altered attributes');
        ok('altered attribute breaks signature verification');
    }
    console.log('\n=== Group 6: issued credential is usable for Leg A (proveHidden) ===');
    {
        const { skHex, pkHex } = bi.issuerKeyGen();
        const ms = ms250();
        const cred = sampleVC();
        const { msg, sPrimeHex } = bi.holderCommit(ms);
        const { partial } = bi.issuerBlindSign(skHex, msg, cred);
        const sigStored = bi.holderUnblind(pkHex, partial, sPrimeHex, ms, cred);
        // Presentation: hide ms (index 0), reveal nothing
        const sig = bi.deserializeSig(sigStored);
        const scalars = bi.fullScalars(ms, cred);
        const c = bbs.randScalar();
        const { proof, sMs, rhoMs } = bbs.proveHidden(sig, scalars, [], c);
        const pk = bbs.ser.g2FromHex(pkHex);
        const res = bbs.verifyHidden(pk, proof, {}, c);
        node_assert_1.strict.equal(res.ok, true, 'hidden-ms presentation of the issued credential verifies');
        node_assert_1.strict.equal(sMs, bbs.curve.fAdd(rhoMs, bbs.curve.fMul(c, ms)), 'sMs = ρ_ms + c·ms (Leg C contract)');
        ok('issued credential drives a valid hidden-ms proof exposing sMs');
        // Reveal one attribute (index 1) and check it is enforced
        const res2 = bbs.proveHidden(sig, scalars, [1], c);
        node_assert_1.strict.equal(bbs.verifyHidden(pk, res2.proof, { 1: scalars[1] }, c).ok, true, 'reveal idx 1 verifies');
        node_assert_1.strict.equal(bbs.verifyHidden(pk, res2.proof, { 1: bbs.curve.fAdd(scalars[1], 1n) }, c).ok, false, 'wrong revealed attribute fails');
        ok('selective disclosure of an attribute works on the issued credential');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main();
