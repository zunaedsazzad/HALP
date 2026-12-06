"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
/**
 * Tests for the 128-bit master-secret bound and the derived pseudonym keys.
 *
 * Two properties matter here, and both were broken by the previous `Nym = ms·G`
 * derivation once `ms` shrank to 128 bits:
 *   1. the published exponent must be full-width (else Pollard kangaroo is ~2^64)
 *   2. context pseudonyms must not share an exponent (else they are pairing-linkable)
 *
 * Build+run:  npx tsc -p tsconfig.test.json && node _tbuild/test/nym-key.test.js
 */
const node_assert_1 = require("node:assert");
const bls12_381_js_1 = require("@noble/curves/bls12-381.js");
const crypto_utils_1 = require("../src/crypto-utils");
let passed = 0;
const ok = (n) => { console.log(`  ✓ ${n}`); passed++; };
function main() {
    console.log('\n=== master-secret bound & pseudonym key derivation ===\n');
    // ── the bound itself ────────────────────────────────────────────────────────
    {
        node_assert_1.strict.equal(crypto_utils_1.FieldOperations.MS_BITS, 128, 'MS_BITS is the Leg C parameter t');
        node_assert_1.strict.equal(crypto_utils_1.FieldOperations.MS_BOUND, 1n << 128n, 'MS_BOUND matches MS_BITS');
        let maxBits = 0;
        for (let i = 0; i < 2000; i++) {
            const ms = crypto_utils_1.FieldOperations.randomMasterSecret();
            node_assert_1.strict.ok(crypto_utils_1.FieldOperations.isValidMasterSecret(ms), 'generated secret is in range');
            maxBits = Math.max(maxBits, ms.toString(2).length);
        }
        // Uniform on [0,2^128) means the top bit is set about half the time; if the mask
        // were wrong (off-by-one, or a modular reduction) this would not reach 128.
        node_assert_1.strict.equal(maxBits, 128, `2000 draws should include a 128-bit value, saw ${maxBits}`);
        ok('randomMasterSecret is uniform on [0, 2^128) — 2000 draws, all in range');
        node_assert_1.strict.throws(() => crypto_utils_1.FieldOperations.assertMasterSecret(1n << 128n, 'test'), /0 <= ms < 2\^128/);
        node_assert_1.strict.throws(() => crypto_utils_1.FieldOperations.assertMasterSecret(-1n, 'test'), /0 <= ms < 2\^128/);
        // A legacy 250-bit secret is exactly what must not slip through.
        node_assert_1.strict.throws(() => crypto_utils_1.FieldOperations.assertMasterSecret((1n << 249n) + 7n, 'test'), /regenerate/);
        ok('assertMasterSecret rejects oversized, negative and legacy 250-bit secrets');
    }
    // ── the nym key is full-width, not the 128-bit secret ───────────────────────
    {
        const r = bls12_381_js_1.bls12_381.fields.Fr.ORDER;
        let minBits = 1024;
        for (let i = 0; i < 500; i++) {
            const ms = crypto_utils_1.FieldOperations.randomMasterSecret();
            const k = crypto_utils_1.G1Operations.deriveNymKey(ms, 'ctx');
            node_assert_1.strict.ok(k > 0n && k < r, 'nym key is a valid nonzero scalar');
            node_assert_1.strict.notEqual(k, ms, 'nym key is not the master secret');
            minBits = Math.min(minBits, k.toString(2).length);
        }
        // Full-width keys are ~255 bits. If deriveNymKey ever returned something bounded
        // by 2^128 the minimum over 500 draws would sit near 128, not near 250.
        node_assert_1.strict.ok(minBits > 200, `nym keys should be full-width, smallest was ${minBits} bits`);
        ok(`derived nym keys are uniform over the full scalar field (min ${minBits} bits of 500)`);
        // Determinism — a pseudonym that is not stable is not a pseudonym.
        const ms = crypto_utils_1.FieldOperations.randomMasterSecret();
        node_assert_1.strict.equal(crypto_utils_1.G1Operations.deriveNymKey(ms, 'a'), crypto_utils_1.G1Operations.deriveNymKey(ms, 'a'), 'deterministic');
        node_assert_1.strict.ok(crypto_utils_1.G1Operations.derivePseudonym(ms, 'a').equals(crypto_utils_1.G1Operations.derivePseudonym(ms, 'a')), 'pseudonym is deterministic in (ms, context)');
        node_assert_1.strict.notEqual(crypto_utils_1.G1Operations.deriveNymKey(ms, 'a'), crypto_utils_1.G1Operations.deriveNymKey(ms, 'b'), 'different contexts give different keys');
        node_assert_1.strict.notEqual(crypto_utils_1.G1Operations.deriveNymKey(ms, ''), crypto_utils_1.G1Operations.deriveNymKey(ms, 'a'), 'base and context keys differ');
        ok('pseudonyms are deterministic per (ms, context) and distinct across contexts');
        node_assert_1.strict.throws(() => crypto_utils_1.G1Operations.deriveNymKey(1n << 200n, 'x'), /0 <= ms < 2\^128/, 'deriveNymKey refuses an out-of-range secret');
        ok('deriveNymKey enforces the master-secret bound');
    }
    // ── cross-context separation ────────────────────────────────────────────────
    //
    // NOTE on what is and is not claimed here. On BLS12-381 (a Type-3 pairing with no
    // efficient G1→G2 map) two pseudonyms sharing one exponent, N_i = ms·H2C(ctx_i), are
    // NOT linkable by a pairing test alone: deciding it is the co-DDH problem, which is
    // assumed hard. So the shared exponent was not an outright break.
    //
    // What it did do is make cross-context unlinkability *rest on* co-DDH, and make every
    // pseudonym confirmable against a single witness of the exponent. Per-context keys
    // remove that dependency entirely: the exponents are independent, so there is no
    // algebraic relation left to decide, hard or otherwise. That is what these tests pin.
    {
        const ms = crypto_utils_1.FieldOperations.randomMasterSecret();
        const c1 = 'credential:UniversityDegree';
        const c2 = 'credential:DriversLicence';
        const P1 = crypto_utils_1.G1Operations.hashToCurve(`BBS_PSEUDONYM_${c1}`);
        const P2 = crypto_utils_1.G1Operations.hashToCurve(`BBS_PSEUDONYM_${c2}`);
        // Positive control — a SHARED exponent k. Anyone holding a G2 witness Ŵ = k·g2
        // (a leak, a key-registration artefact, a second protocol reusing k) can confirm
        // EVERY pseudonym of that holder at once: e(N_i, g2) == e(P_i, Ŵ) for all i.
        const k = crypto_utils_1.G1Operations.deriveNymKey(ms, 'shared');
        const W = bls12_381_js_1.bls12_381.G2.Point.BASE.multiply(k);
        const g2 = bls12_381_js_1.bls12_381.G2.Point.BASE;
        for (const [P, name] of [[P1, 'ctx1'], [P2, 'ctx2']]) {
            const shared = P.multiply(k);
            node_assert_1.strict.equal(bls12_381_js_1.bls12_381.fields.Fp12.eql(bls12_381_js_1.bls12_381.pairing(shared, g2), bls12_381_js_1.bls12_381.pairing(P, W)), true, `shared exponent confirmable at ${name}`);
        }
        ok('positive control — one witness of a shared exponent confirms every context at once');
        // The real derivation: independent exponents, so a witness of one context's key
        // says nothing about any other context.
        const N1 = crypto_utils_1.G1Operations.derivePseudonym(ms, c1);
        const N2 = crypto_utils_1.G1Operations.derivePseudonym(ms, c2);
        const W1 = bls12_381_js_1.bls12_381.G2.Point.BASE.multiply(crypto_utils_1.G1Operations.deriveNymKey(ms, c1));
        node_assert_1.strict.equal(bls12_381_js_1.bls12_381.fields.Fp12.eql(bls12_381_js_1.bls12_381.pairing(N1, g2), bls12_381_js_1.bls12_381.pairing(P1, W1)), true, 'the matching witness still confirms its own context');
        node_assert_1.strict.equal(bls12_381_js_1.bls12_381.fields.Fp12.eql(bls12_381_js_1.bls12_381.pairing(N2, g2), bls12_381_js_1.bls12_381.pairing(P2, W1)), false, "context 1's witness must say nothing about context 2");
        ok('per-context keys confine a leaked exponent to the context it belongs to');
        // Different holders under the same context must also be distinct.
        const ms2 = crypto_utils_1.FieldOperations.randomMasterSecret();
        node_assert_1.strict.equal(crypto_utils_1.G1Operations.derivePseudonym(ms2, c1).equals(N1), false, 'two holders get different pseudonyms in the same context');
        ok('pseudonyms separate holders within a context');
    }
    console.log(`\n✅ ALL ${passed} CHECKS PASSED\n`);
}
main();
